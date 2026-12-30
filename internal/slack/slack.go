// Package slack calls the few Slack methods that Baxter needs: checking a
// bot token, reading one thread and posting one alert. It has no method that
// takes a URL or a method name, and an error never contains a token, the text
// of a message or what Slack wrote in prose.
package slack

import (
	"context"
	"encoding/json/jsontext"
	"errors"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/zksecurity/baxter/internal/secret"
	"github.com/zksecurity/baxter/internal/strictjson"
)

const (
	baseURL     = "https://slack.com/api/"
	callTimeout = 10 * time.Second
	maxResponse = 8 << 20
	maxAttempts = 3 // only of a call that Slack refused with a rate limit
	// Slack always sends Retry-After. This is for a proxy that drops it.
	defaultRetryAfter = 30 * time.Second
	// PageSize is what Slack recommends as the most for one page.
	PageSize = 200
)

// Codes for what Slack did not answer with a code of its own.
const (
	CodeRateLimited    = "ratelimited"
	CodeNoAnswer       = "no_answer" // it is unknown whether Slack did it
	CodeWrongWorkspace = "wrong_workspace"
	CodeNotBot         = "not_a_bot_token"
	codeUnknown        = "unknown_error"
)

// Error is a failed call. Code is one of ours or a code of Slack such as
// not_in_channel, and is safe to log.
type Error struct{ Code string }

func (e *Error) Error() string { return "Slack: " + e.Code }

// Code returns the code of a failure, for a log.
func Code(err error) string {
	var e *Error
	if errors.As(err, &e) {
		return e.Code
	}
	return codeUnknown
}

var (
	errorCode   = regexp.MustCompile(`^[a-z][a-z0-9_]{0,63}$`)
	workspaceID = regexp.MustCompile(`^T[A-Z0-9]{2,20}$`)
	memberID    = regexp.MustCompile(`^[UW][A-Z0-9]{2,20}$`)
	channelID   = regexp.MustCompile(`^[CGD][A-Z0-9]{2,20}$`)
	timestamp   = regexp.MustCompile(`^[0-9]{10}\.[0-9]{6}$`)
	botToken    = regexp.MustCompile(`^xoxb-[A-Za-z0-9-]{1,250}$`)
)

// ValidWorkspace, ValidMember, ValidChannel and ValidTimestamp check IDs as
// Slack writes them. A name such as #general is never accepted for one.
func ValidWorkspace(id string) bool      { return workspaceID.MatchString(id) }
func ValidMember(id string) bool         { return memberID.MatchString(id) }
func ValidChannel(id string) bool        { return channelID.MatchString(id) }
func ValidTimestamp(ts string) bool      { return timestamp.MatchString(ts) }
func ValidBotToken(s secret.String) bool { return botToken.MatchString(s.Reveal()) }

// Time is when Slack got the message with this timestamp.
func Time(ts string) (time.Time, bool) {
	if !ValidTimestamp(ts) {
		return time.Time{}, false
	}
	seconds, _ := strconv.ParseInt(ts[:10], 10, 64)
	micros, _ := strconv.ParseInt(ts[11:], 10, 64)
	return time.Unix(seconds, micros*1000).UTC(), true
}

// Client holds one bot token for one workspace.
type Client struct {
	token     secret.String
	workspace string
	http      http.Client

	mu       sync.Mutex
	verified bool
	until    map[string]time.Time // by method, from Retry-After
}

// New returns a client. base can be nil, and is for tests otherwise.
func New(token secret.String, workspace string, base *http.Client) *Client {
	c := &Client{token: token, workspace: workspace, until: map[string]time.Time{}}
	if base != nil {
		c.http = *base
	}
	// Never send the token to another address.
	c.http.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return c
}

// verify checks once that the token is that of a bot in the workspace of the
// configuration. A user token would act as a person.
func (c *Client) verify(ctx context.Context) error {
	c.mu.Lock()
	verified := c.verified
	c.mu.Unlock()
	if verified {
		return nil
	}
	if !ValidBotToken(c.token) {
		return &Error{CodeNotBot}
	}
	var who struct {
		Team string `json:"team_id"`
		Bot  string `json:"bot_id"`
	}
	if err := c.call(ctx, "auth.test", nil, &who); err != nil {
		return err
	}
	if who.Team == "" || who.Team != c.workspace {
		return &Error{CodeWrongWorkspace}
	}
	if who.Bot == "" {
		return &Error{CodeNotBot}
	}
	c.mu.Lock()
	c.verified = true
	c.mu.Unlock()
	return nil
}

// Page is a part of a thread, oldest message first.
type Page struct {
	Messages []Message `json:"messages"`
	HasMore  bool      `json:"has_more"`
	Metadata struct {
		Next string `json:"next_cursor"`
	} `json:"response_metadata"`
}

// Message has the fields that tell who wrote what. Attachments and Files are
// only counted: they can hold the words of someone else.
type Message struct {
	Type         string           `json:"type"`
	Subtype      string           `json:"subtype"`
	Hidden       bool             `json:"hidden"`
	User         string           `json:"user"`
	Team         string           `json:"team"`
	BotID        string           `json:"bot_id"`
	AppID        string           `json:"app_id"`
	BotProfile   jsontext.Value   `json:"bot_profile"`
	DisplayAsBot bool             `json:"display_as_bot"`
	ClientID     string           `json:"client_msg_id"`
	TS           string           `json:"ts"`
	ThreadTS     string           `json:"thread_ts"`
	LatestReply  string           `json:"latest_reply"`
	ReplyCount   *int             `json:"reply_count"` // absent on a message with no thread
	Text         string           `json:"text"`
	Blocks       []jsontext.Value `json:"blocks"`
	Attachments  []jsontext.Value `json:"attachments"`
	Files        []jsontext.Value `json:"files"`
	Edited       *struct {
		User string `json:"user"`
		TS   string `json:"ts"`
	} `json:"edited"`
}

// Replies returns one page of a thread, which starts with its first message.
func (c *Client) Replies(ctx context.Context, channel, thread, cursor string) (Page, error) {
	if err := c.verify(ctx); err != nil {
		return Page{}, err
	}
	form := url.Values{"channel": {channel}, "ts": {thread}, "limit": {strconv.Itoa(PageSize)}}
	if cursor != "" {
		form.Set("cursor", cursor)
	}
	var page Page
	err := c.call(ctx, "conversations.replies", form, &page)
	return page, err
}

// Post sends one message, which has to be escaped already. Slack does not
// load a preview of any link in it. After CodeNoAnswer the message may be
// there, so sending it again could repeat it.
func (c *Client) Post(ctx context.Context, channel, text string) error {
	if err := c.verify(ctx); err != nil {
		return err
	}
	return c.call(ctx, "chat.postMessage", url.Values{
		"channel": {channel}, "text": {text}, "unfurl_links": {"false"}, "unfurl_media": {"false"},
	}, nil)
}

// Escape makes text safe to put into a message. It cannot be a mention or a
// link then.
func Escape(text string) string {
	return strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;").Replace(text)
}

// call repeats only what Slack refused to do because of a rate limit.
func (c *Client) call(ctx context.Context, method string, form url.Values, dst any) error {
	for try := 1; ; try++ {
		if err := c.wait(ctx, method); err != nil {
			return err
		}
		err := c.once(ctx, method, form, dst)
		if err == nil || Code(err) != CodeRateLimited || try == maxAttempts {
			return err
		}
	}
}

// wait blocks until Slack allows the next call of the method. It fails at once
// if that is after the deadline.
func (c *Client) wait(ctx context.Context, method string) error {
	c.mu.Lock()
	until := c.until[method]
	c.mu.Unlock()
	left := time.Until(until)
	if left <= 0 {
		return nil
	}
	if end, ok := ctx.Deadline(); ok && end.Before(until) {
		return &Error{CodeRateLimited}
	}
	timer := time.NewTimer(left)
	defer timer.Stop()
	select {
	case <-timer.C:
		return nil
	case <-ctx.Done():
		return &Error{CodeRateLimited}
	}
}

func (c *Client) once(ctx context.Context, method string, form url.Values, dst any) error {
	ctx, cancel := context.WithTimeout(ctx, callTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, baseURL+method, strings.NewReader(form.Encode()))
	if err != nil {
		return &Error{codeUnknown}
	}
	req.Header.Set("Authorization", "Bearer "+c.token.Reveal())
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	resp, err := c.http.Do(req)
	if err != nil {
		return &Error{CodeNoAnswer} // the error of net/http can name the address
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusTooManyRequests {
		after := defaultRetryAfter
		if n, err := strconv.Atoi(resp.Header.Get("Retry-After")); err == nil && n >= 0 && n <= 3600 {
			after = time.Duration(n) * time.Second
		}
		c.mu.Lock()
		c.until[method] = time.Now().Add(after)
		c.mu.Unlock()
		return &Error{CodeRateLimited}
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxResponse+1))
	if err != nil || len(raw) > maxResponse || resp.StatusCode != http.StatusOK {
		return &Error{CodeNoAnswer}
	}
	var status struct {
		OK    bool   `json:"ok"`
		Error string `json:"error"`
	}
	if strictjson.Unmarshal(raw, &status) != nil {
		return &Error{CodeNoAnswer}
	}
	if !status.OK {
		if !errorCode.MatchString(status.Error) {
			return &Error{codeUnknown}
		}
		return &Error{status.Error}
	}
	if dst != nil && strictjson.Unmarshal(raw, dst) != nil {
		return &Error{CodeNoAnswer}
	}
	return nil
}

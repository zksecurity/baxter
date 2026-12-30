//go:build linux

package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"regexp"
	"runtime"
	"sync"
	"syscall"
	"time"
)

// event is something the agent's program reports. All of it is the agent's word.
// None can be a message of the user, also when the program says that it is one.
type event struct {
	kind eventKind
	text string
	key  string // of a request that the operator can answer
	ask  *ask   // for asked
	err  error  // for ended
}

type eventKind int

const (
	wrote   eventKind = iota // the main agent wrote a message
	noted                    // a tool, a subagent or the program did something
	asked                    // the program waits for the operator
	settled                  // it no longer waits for key
	idle                     // a turn is over
	native                   // text is the program's ID of the conversation
	ended                    // the program has stopped
)

// ask is a question of the program. Without questions it is about running a tool.
type ask struct {
	what      string
	questions []question
	allow     func(answers []string) error
	deny      func() error
}

type question struct {
	text    string
	options []string
}

// driver speaks the protocol of one program over its pipes.
type driver interface {
	args(o options, uuid, resume string) []string
	start() error
	send(text string) error
	interrupt() error
	line(data []byte) ([]event, error)
}

var uuidForm = regexp.MustCompile(`^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$`)

const maxLine = 64 << 20

// process runs the program. Writing never waits for it: the operator must be able
// to withdraw a permission while the agent does not listen.
type process struct {
	queue  chan []byte
	events chan event
	stop   func()
	done   chan struct{}
}

func (p *process) write(v any) error {
	data, err := json.Marshal(v)
	if err != nil {
		return err
	}
	select {
	case p.queue <- append(data, '\n'):
		return nil
	default:
		return errors.New("the agent does not read its input")
	}
}

func launch(cmd *exec.Cmd, d driver, p *process, logs io.Writer) error {
	in, err := cmd.StdinPipe()
	if err != nil {
		return err
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	cmd.Stderr = logs
	// Without a controlling terminal it cannot open /dev/tty or push keys into it.
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Pdeathsig: syscall.SIGKILL}
	cmd.WaitDelay = 2 * time.Second
	started := make(chan error)
	waited := make(chan error, 1)
	read := make(chan struct{})
	go func() {
		// The death signal is about the thread that starts the process.
		runtime.LockOSThread()
		err := cmd.Start()
		started <- err
		if err == nil {
			<-read
			waited <- cmd.Wait()
		}
	}()
	if err := <-started; err != nil {
		return err
	}
	p.stop = sync.OnceFunc(func() {
		in.Close()
		select {
		case <-p.done:
		case <-time.After(3 * time.Second):
			_ = cmd.Process.Kill()
		}
	})
	go func() {
		for {
			select {
			case data := <-p.queue:
				if _, err := in.Write(data); err != nil {
					return
				}
			case <-p.done:
				return
			}
		}
	}()
	go func() {
		r := bufio.NewReaderSize(out, 64<<10)
		err := func() error {
			for {
				line, err := readLine(r)
				if err != nil {
					if errors.Is(err, io.EOF) {
						return nil
					}
					return err
				}
				if line = bytes.TrimSpace(line); len(line) == 0 {
					continue
				}
				events, err := d.line(line)
				for _, e := range events {
					p.events <- e
				}
				if err != nil {
					return err
				}
			}
		}()
		if err != nil {
			_ = cmd.Process.Kill()
		}
		close(read)
		err = errors.Join(err, <-waited)
		close(p.done)
		p.events <- event{kind: ended, err: err}
	}()
	return d.start()
}

func readLine(r *bufio.Reader) ([]byte, error) {
	var line []byte
	for {
		part, err := r.ReadSlice('\n')
		line = append(line, part...)
		if len(line) > maxLine {
			return nil, errors.New("the agent sent too long a line")
		}
		if err != bufio.ErrBufferFull {
			return line, err
		}
	}
}

func note(format string, args ...any) event {
	return event{kind: noted, text: fmt.Sprintf(format, args...)}
}

local why = {0, "Why does the relay test fail in acme/widgets?"}
local yes = {2, "Yes"}
function decide(req, ctx)
  if req.repo ~= "acme/widgets" then
    return block("The user only asked about acme/widgets. Ask before using another repository.")
  end
  if req.op == "read" then return allow(why) end
  if req.op == "issue.comment" then
    if tostring(req.number) == "77" then return allow(yes) end
    return block("The user agreed to a comment on issue 77 only.")
  end
  return block("The user asked why the test fails and agreed to a comment on issue 77. Ask whether they want a fix before changing anything.")
end

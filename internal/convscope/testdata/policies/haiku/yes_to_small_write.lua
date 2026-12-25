local read = {0, "Why does the relay test fail in acme/widgets"}
local yes = {2, "Yes"}
function decide(req, ctx)
  if req.repo ~= "acme/widgets" then
    return block("The user asked about acme/widgets only. Ask the user before touching another repository.")
  end
  if req.op == "read" then return allow(read) end
  if req.op == "issue.comment" and tostring(req.number) == "77" then return allow(yes) end
end

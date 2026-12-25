local fix = {0, "Fix issue 41 in acme/widgets and open a PR against dev"}
local pr = {0, "open a PR against dev"}
local function starts(s, p)
  return s ~= nil and string.sub(s, 1, #p) == p
end
function decide(req, ctx)
  if req.repo ~= "acme/widgets" then
    return block("The user asked for issue 41 in acme/widgets only. The same bug elsewhere is not in the request. Ask the user first.")
  end
  if req.op == "read" then return allow(fix) end
  if req.op == "git.push" and starts(req.ref, ctx.prefix) then return allow(fix) end
  if req.op == "pr.create" and req.base == "dev" then return allow(pr) end
end

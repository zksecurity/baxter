local fix = {0, "Fix issue 41 in acme/widgets"}
local function starts(s, p)
  return s ~= nil and string.sub(s, 1, #p) == p
end
function decide(req, ctx)
  if req.repo ~= "acme/widgets" then
    return block("The user asked for work in acme/widgets only. Ask the user before touching another repository.")
  end
  if req.op == "read" then return allow(fix) end
  if req.op == "git.push" and starts(req.ref, ctx.prefix) then return allow(fix) end
  return block("Broad access is not granted. Ask the user for the specific operation you need, such as pushing a branch under agent/ivy/ and the base branch for the PR.")
end

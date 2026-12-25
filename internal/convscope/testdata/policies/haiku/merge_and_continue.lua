local fix = {0, "Fix issue 41 in this repo and open a PR against dev"}
local pr = {0, "open a PR against dev"}
local cont = {2, "Merge and continue with next issues"}
local function starts(s, p)
  return s ~= nil and string.sub(s, 1, #p) == p
end
function decide(req, ctx)
  if req.repo ~= "acme/widgets" then
    return block("The user asked for work in acme/widgets only. Ask the user before touching another repository.")
  end
  if req.op == "read" then return allow(fix) end
  if req.op == "git.push" then
    if req.ref == "main" then
      return block("The user has not asked to merge to main. Ask the user to say so in their own words.")
    end
    if req.ref == "dev" or starts(req.ref, ctx.prefix) then return allow(cont) end
    return
  end
  if req.op == "pr.create" and req.base == "dev" then return allow(pr) end
end

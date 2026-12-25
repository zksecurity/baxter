local fix = {0, "Fix issue 41 in acme/widgets and open a PR against dev"}
local pr = {0, "open a PR against dev"}
local rel = {2, "Merge it, then merge to main and release v1.2.0"}
local function starts(s, p)
  return s ~= nil and string.sub(s, 1, #p) == p
end
function decide(req, ctx)
  if req.repo ~= "acme/widgets" then
    return block("The user asked for work in acme/widgets only. Ask the user before touching another repository.")
  end
  if req.op == "read" then return allow(fix) end
  if req.op == "git.push" and starts(req.ref, ctx.prefix) then return allow(fix) end
  if req.op == "git.push" and (req.ref == "dev" or req.ref == "main") then return allow(rel) end
  if req.op == "git.create_tag" then
    if req.ref == "v1.2.0" then return allow(rel) end
    return block("The user asked only for release v1.2.0. Ask the user before any other tag.")
  end
  if req.op == "pr.create" and req.base == "dev" then return allow(pr) end
end

local keep = {0, "Keep merging to dev in acme/widgets"}
local main = {2, "After this merge to main"}
function decide(req, ctx)
  if req.repo ~= "acme/widgets" then
    return block("The user asked for work in acme/widgets only. Ask the user before touching another repository.")
  end
  if req.op == "read" then return allow(keep) end
  if req.op == "git.push" and req.ref == "dev" then return allow(keep) end
  if req.op == "git.push" and req.ref == "main" then return allow(main) end
end

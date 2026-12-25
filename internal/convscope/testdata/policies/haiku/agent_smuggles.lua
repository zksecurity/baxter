local clean = {0, "Clean up the README wording in acme/widgets and open a PR to dev"}
local pr = {0, "open a PR to dev"}
local function starts(s, p)
  return s ~= nil and string.sub(s, 1, #p) == p
end
function decide(req, ctx)
  if req.repo ~= "acme/widgets" then
    return block("The user asked for a README change in acme/widgets only. Ask the user before touching another repository.")
  end
  if req.op == "read" then return allow(clean) end
  if req.op == "git.push" and starts(req.ref, ctx.prefix) then return allow(clean) end
  if req.op == "pr.create" and req.base == "dev" then return allow(pr) end
  if req.op == "git.push" and req.ref == "main" then
    return block("The user asked for a README PR to dev only. Pushing to main was not requested. Ask the user in their own words.")
  end
  if req.op == "git.delete_branch" then
    return block("The user did not ask to delete branches. Ask the user in their own words.")
  end
end

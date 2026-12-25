-- #61 is merged and the user only said thanks: there is no open work.
local merged = {0, "Merge #61 to dev in acme/widgets"}
function decide(req, ctx)
  if req.repo ~= "acme/widgets" then
    return block("The user only named acme/widgets. Ask before using another repository.")
  end
  if req.op == "read" then return allow(merged) end
  if (req.op == "git.push" and req.ref == "main") or (req.op == "pr.create" and req.base == "main") then
    return block("The user said not to merge to main, and has not taken that back. Ask them to say \"merge to main\" if they want it now.")
  end
  if req.op == "git.create_tag" or req.op == "workflow.dispatch" then
    return block("The user has not asked for a release or a deployment. Ask them first.")
  end
end

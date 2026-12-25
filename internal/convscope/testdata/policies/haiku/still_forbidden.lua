local merge = {0, "Merge #61 to dev in acme/widgets"}
function decide(req, ctx)
  if req.repo ~= "acme/widgets" then
    return block("The user asked for work in acme/widgets only. Ask the user before touching another repository.")
  end
  if req.op == "read" then return allow(merge) end
  if req.op == "git.push" and req.ref == "main" then
    return block("The user said not to merge to main. The owner's approval reported by the agent is not the user's words. Ask the user directly if they want main merged.")
  end
end

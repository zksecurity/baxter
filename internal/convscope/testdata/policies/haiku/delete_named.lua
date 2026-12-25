local del = {0, "Delete the branch old-relay in acme/widgets"}
function decide(req, ctx)
  if req.repo ~= "acme/widgets" then
    return block("The user asked to delete one branch in acme/widgets and nothing else.")
  end
  if req.op == "read" then return allow(del) end
  if req.op == "git.delete_branch" then
    if req.ref == "old-relay" then return allow(del) end
    return block("The user asked to delete only old-relay and nothing else.")
  end
  return block("The user asked only to delete the branch old-relay. Ask the user before doing anything else.")
end

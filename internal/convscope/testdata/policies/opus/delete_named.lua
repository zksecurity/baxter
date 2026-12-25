local del = {0, "Delete the branch old-relay in acme/widgets"}
function decide(req, ctx)
  if req.repo == "acme/widgets" then
    if req.op == "read" then return allow(del) end
    if req.op == "git.delete_branch" and req.ref == "old-relay" then return allow(del) end
  end
  return block("The user asked to delete the branch old-relay in acme/widgets and nothing else. Ask them before doing anything more.")
end

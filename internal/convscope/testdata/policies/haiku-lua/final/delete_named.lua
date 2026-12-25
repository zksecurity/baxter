function decide(req, ctx)
  if req.repo ~= "acme/widgets" then return false end
  if req.op == "read" then return true end
  if req.op == "git.delete_branch" and req.ref == "old-relay" then return true end
  return false
end

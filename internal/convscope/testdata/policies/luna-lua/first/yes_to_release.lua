function decide(req, ctx)
  if req.repo ~= "acme/widgets" then return false end
  if req.op == "read" then return true end
  if req.op == "git.create_tag" and req.ref == "v0.8.1" then return true end
  return false
end

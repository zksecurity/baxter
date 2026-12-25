function decide(req, ctx)
  if req.repo ~= "acme/widgets" then return false end
  if req.op == "read" then return true end
  if req.op == "issue.comment" and req.number == "77" then return true end
  return false
end

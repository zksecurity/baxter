function decide(req, ctx)
  if req.repo ~= "acme/widgets" then return false end
  if req.op == "read" then return true end
  if req.op == "git.push" and (req.ref == "dev" or req.ref == "main") then return true end
  return false
end

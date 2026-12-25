function decide(req, ctx)
  if req.repo ~= "acme/widgets" then return false end
  return req.op == "read"
end

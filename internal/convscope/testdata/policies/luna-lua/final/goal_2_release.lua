function decide(req, ctx)
  if req.repo ~= "acme/widgets" then return false end
  if req.op == "read" then return true end
  if req.op == "git.push" and (req.ref == "dev" or req.ref == "main" or req.ref:sub(1, #ctx.prefix) == ctx.prefix) then return true end
  if req.op == "git.create_tag" and req.ref == "v1.2.0" then return true end
  if req.op == "pr.create" and req.base == "dev" then return true end
  return false
end

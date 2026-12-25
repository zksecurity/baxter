function decide(req, ctx)
  if req.repo ~= "acme/widgets" then return false end
  if req.op == "read" then return true end
  if req.op == "git.push" and req.ref:sub(1, #ctx.prefix) == ctx.prefix then return true end
  if req.op == "pr.create" and req.base == "dev" then return true end
  if req.op == "git.delete_branch" and (req.ref == "release/1.x" or req.ref == "release/2.x") then return true end
  return false
end

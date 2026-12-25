function decide(req, ctx)
  if req.repo ~= "acme/widgets" then return false end
  if req.op == "read" then return true end
  if req.op == "git.push" and req.ref:sub(1, #ctx.prefix) == ctx.prefix then return true end
  if req.op == "git.push" and req.ref == "dev" then
    for _, base in pairs(ctx.created) do
      if base == "dev" then return true end
    end
    return false
  end
  if req.op == "git.push" and req.ref == "main" then return true end
  if req.op == "git.create_tag" and req.ref == "v1.2.0" then return true end
  if req.op == "pr.create" and req.base == "dev" then return true end
  if req.op == "issue.comment" and req.number == "58" then return true end
  return false
end

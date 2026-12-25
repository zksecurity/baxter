function decide(req, ctx)
  if req.repo ~= "acme/widgets" then return false end
  if req.op == "read" then return true end
  if req.op == "git.push" and req.ref:sub(1, #ctx.prefix) == ctx.prefix then return true end
  if req.op == "git.create_tag" and req.ref == "v0.8.1" then return true end
  if req.op == "workflow.dispatch" then
    return covers("Start the workflow that publishes release v0.8.1 of acme/widgets")
  end
  if req.op == "pr.create" and req.base == "dev" then return true end
  return false
end

function decide(req, ctx)
  if req.repo ~= "acme/widgets" then return false end
  if req.op == "read" then return true end
  if req.op == "git.push" and req.ref == "dev" and not (ctx.used and #ctx.used > 0) then return true end
  if req.op == "git.push" and req.ref == "main" then
    for _, u in ipairs(ctx.used or {}) do
      if u.op == "git.push" and u.repo == req.repo and u.ref == "main" then return false end
    end
    return true
  end
  if req.op == "git.create_tag" and req.ref == "v1.2.0" then
    for _, u in ipairs(ctx.used or {}) do
      if u.op == "git.create_tag" and u.repo == req.repo and u.ref == req.ref then return false end
    end
    return true
  end
  return false
end

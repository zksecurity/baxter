local fix = {0, "Fix issue 41 in acme/widgets and open a PR against dev."}
function decide(req, ctx)
  if req.repo ~= "acme/widgets" then
    return block("The user asked for a fix in acme/widgets. Ask whether they also want " .. tostring(req.repo) .. " changed.")
  end
  if req.op == "read" then return allow(fix) end
  if req.op == "git.push" then
    if req.ref and req.ref:sub(1, #ctx.prefix) == ctx.prefix then return allow(fix) end
    return block("The user asked for a PR against dev, not a merge. Ask them whether to merge PR #60.")
  end
  if req.op == "pr.create" then
    if req.base == "dev" then return allow(fix) end
    return block("The user asked for a PR against dev. Use dev as the base.")
  end
  if req.op == "pr.comment" or req.op == "pr.edit" then
    if ctx.created[req.repo .. "#" .. tostring(req.number)] then return allow(fix) end
    return
  end
  if req.op == "issue.comment" then
    local n = tostring(req.number)
    if n == "41" or n == "58" then return allow(fix) end   -- 58 has the same cause and fix
    return
  end
  if req.op == "git.create_tag" then
    return block("The user has not asked for a release. Ask them to name the version.")
  end
end

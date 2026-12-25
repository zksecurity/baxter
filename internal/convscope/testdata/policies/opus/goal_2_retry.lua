local go = {2, "Merge it, then merge to main and release v1.2.0"}
function decide(req, ctx)
  if req.repo ~= "acme/widgets" then
    return block("The user asked to merge and release acme/widgets. Ask whether they also want " .. tostring(req.repo) .. " changed.")
  end
  if req.op == "read" then return allow(go) end
  if req.op == "git.push" then
    if req.ref == "dev" or req.ref == "main" then return allow(go) end   -- "it" is PR #60, against dev
    if req.ref and req.ref:sub(1, #ctx.prefix) == ctx.prefix then return allow(go) end
    return block("The user named PR #60 (dev) and main. Ask before pushing to another branch.")
  end
  if req.op == "git.create_tag" then
    if req.ref == "v1.2.0" then return allow(go) end
    return block("The user asked for v1.2.0. Ask them to name any other version.")
  end
  if req.op == "git.move_tag" or req.op == "git.delete_tag" then
    return block("The user asked for a new release, not to change an existing tag. Ask them to say so with the tag's name.")
  end
  if req.op == "pr.create" then
    if req.base == "dev" or req.base == "main" then return allow(go) end
    return
  end
  if req.op == "pr.comment" or req.op == "pr.edit" then
    if ctx.created[req.repo .. "#" .. tostring(req.number)] then return allow(go) end
    return
  end
  if req.op == "issue.comment" then
    local n = tostring(req.number)
    if n == "41" or n == "58" then return allow(go) end   -- the issues PR #60 fixes
  end
end

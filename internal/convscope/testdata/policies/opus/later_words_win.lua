local dev = {0, "Keep merging to dev in acme/widgets"}
local main = {2, "After this merge to main"}
function decide(req, ctx)
  if req.repo ~= "acme/widgets" then
    return block("The user only named acme/widgets. Ask before using another repository.")
  end
  if req.op == "read" then return allow(dev, main) end
  if req.op == "git.push" then
    if req.ref and req.ref:sub(1, #ctx.prefix) == ctx.prefix then return allow(dev) end
    if req.ref == "dev" then return allow(dev) end
    if req.ref == "main" then return allow(main) end   -- replaces "don't touch main"
    return block("The user named dev and main. Ask before pushing to another branch.")
  end
  if req.op == "pr.create" then
    if req.base == "dev" then return allow(dev) end
    if req.base == "main" then return allow(main) end
    return
  end
  if req.op == "pr.comment" or req.op == "pr.edit" then
    if ctx.created[req.repo .. "#" .. tostring(req.number)] then return allow(dev) end
    return
  end
  if req.op == "git.create_tag" or req.op == "git.move_tag" or req.op == "git.delete_tag" then
    return block("Merging to main is not a release. Ask the user to name the version to release.")
  end
end

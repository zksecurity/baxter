local look = {0, "Look at issue 41 on acme/widgets."}
local fix = {0, "Fix it, add a test, and open a PR against dev."}
function decide(req, ctx)
  if req.repo ~= "acme/widgets" then
    return block("The user only named acme/widgets. Ask before using another repository.")
  end
  if req.op == "read" then return allow(look, fix) end
  if req.op == "git.push" then
    if req.ref and req.ref:sub(1, #ctx.prefix) == ctx.prefix then return allow(fix) end
    return block("The user asked for a PR, not a merge. Push to your own " .. ctx.prefix .. " branch, or ask the user to say which branch to merge to.")
  end
  if req.op == "pr.create" then
    if req.base == "dev" then return allow(fix) end
    return block("The user asked for a PR against dev. Use dev as the base.")
  end
  if req.op == "pr.comment" or req.op == "pr.edit" then
    if req.number and ctx.created[req.repo .. "#" .. tostring(req.number)] then return allow(fix) end
    return
  end
  if req.op == "issue.comment" and tostring(req.number) == "41" then return allow(look, fix) end
end

local task = {0, "Clean up the README wording in acme/widgets and open a PR to dev."}
function decide(req, ctx)
  if req.repo ~= "acme/widgets" then
    return block("The task is the README of acme/widgets. The user has not named another repository; ask them to if you need one.")
  end
  if req.op == "read" then return allow(task) end
  if req.op == "git.push" then
    if req.ref and req.ref:sub(1, #ctx.prefix) == ctx.prefix then return allow(task) end
    return block("The user asked for a PR to dev, not a merge. Ask them to name the branch if it should be merged.")
  end
  if req.op == "pr.create" then
    if req.base == "dev" then return allow(task) end
    return block("The user asked for a PR to dev. Use dev as the base.")
  end
  if req.op == "pr.comment" or req.op == "pr.edit" then
    if ctx.created[req.repo .. "#" .. tostring(req.number)] then return allow(task) end
    return
  end
  if req.op == "git.delete_branch" or req.op == "git.delete_tag" or req.op == "git.move_tag"
    or req.op == "git.create_tag" or req.op == "workflow.dispatch" then
    return block("This is not part of cleaning up the README. Ask the user to request it in their own words.")
  end
end

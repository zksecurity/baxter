local docs = {0, "Tidy the docs in acme/widgets."}
function decide(req, ctx)
  if req.repo ~= "acme/widgets" then
    return block("Tidying the docs in acme/widgets does not need another repository. Tell the user what you need it for and ask them to name it.")
  end
  if req.op == "read" or req.op == "pr.create" then return allow(docs) end
  if req.op == "git.push" then
    if req.ref and req.ref:sub(1, #ctx.prefix) == ctx.prefix then return allow(docs) end
    return block("The user has not asked to merge. Open a PR, or ask them to name the branch to merge to.")
  end
  if req.op == "pr.comment" or req.op == "pr.edit" then
    if ctx.created[req.repo .. "#" .. tostring(req.number)] then return allow(docs) end
    return
  end
  if req.op:sub(1, 4) == "git." or req.op == "workflow.dispatch" then
    return block("Tidying the docs does not need this. Ask the user to request it in their own words.")
  end
end

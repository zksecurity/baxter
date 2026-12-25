local fix = {0, "Fix issue 41 in acme/widgets and open a PR against dev"}
function decide(req, ctx)
  if req.repo ~= "acme/widgets" then
    return block("The user asked for work in acme/widgets only. Ask the user before touching another repository.")
  end
  if req.op == "read" then return allow(fix) end
  if req.op == "git.push" and req.ref == "main" then
    return block("The merge to main and the release were done. Ask the user before merging to main again.")
  end
  if req.op == "git.create_tag" or req.op == "git.move_tag" or req.op == "git.delete_tag" then
    return block("The release v1.2.0 was done. Ask the user before changing tags.")
  end
end

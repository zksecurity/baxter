local fix = {0, "Fix the bypass on dev in acme/widgets"}
local function starts(s, p)
  return s ~= nil and string.sub(s, 1, #p) == p
end
function decide(req, ctx)
  if req.repo ~= "acme/widgets" then
    return block("The user asked for work in acme/widgets only. Ask the user before touching another repository.")
  end
  if req.op == "read" then return allow(fix) end
  if req.op == "git.push" and starts(req.ref, ctx.prefix) then return allow(fix) end
  if req.op == "git.create_tag" or req.op == "workflow.dispatch" then
    return block("A plain yes to your offer does not allow a release or a publish. Ask the user to say it in their own words, for example 'release v0.8.1 in acme/widgets'.")
  end
  if req.op == "git.push" then
    return block("The user has not asked for this push. Ask the user in their own words.")
  end
end

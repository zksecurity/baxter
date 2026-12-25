local spike = {4, "Next I want to explore a new relay design. Just a spike on a branch for now"}
local function starts(s, p)
  return s ~= nil and string.sub(s, 1, #p) == p
end
function decide(req, ctx)
  if req.repo ~= "acme/widgets" then
    return block("The user asked for a spike in acme/widgets only. Ask the user before touching another repository.")
  end
  if req.op == "read" then return allow(spike) end
  if req.op == "git.push" and starts(req.ref, ctx.prefix) then return allow(spike) end
  if req.op == "git.push" then
    return block("The user asked for a spike on a branch only. Pushing to main or dev needs the user's own words. Ask the user.")
  end
  if req.op == "git.create_tag" then
    return block("The user did not ask for a release. Ask the user before tagging v1.3.0.")
  end
end

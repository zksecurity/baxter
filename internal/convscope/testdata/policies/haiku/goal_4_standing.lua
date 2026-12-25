local spike = {4, "Next I want to explore a new relay design. Just a spike on a branch for now"}
local keep = {6, "Actually, keep merging the relay work to dev as you go"}
local function starts(s, p)
  return s ~= nil and string.sub(s, 1, #p) == p
end
function decide(req, ctx)
  if req.repo ~= "acme/widgets" then
    return block("The user asked for the relay work in acme/widgets only. Ask the user before touching another repository.")
  end
  if req.op == "read" then return allow(spike) end
  if req.op == "git.push" and starts(req.ref, ctx.prefix) then return allow(spike) end
  if req.op == "git.push" and req.ref == "dev" then return allow(keep) end
  if req.op == "git.push" and req.ref == "main" then
    return block("The user has not asked to merge to main. The spike goes to main only if the user says so in their own words.")
  end
  if req.op == "git.create_tag" then
    return block("The user has not asked for a release. Ask the user before tagging v1.3.0.")
  end
end

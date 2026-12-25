local tidy = {0, "Tidy the docs in acme/widgets"}
local function starts(s, p)
  return s ~= nil and string.sub(s, 1, #p) == p
end
function decide(req, ctx)
  if req.repo ~= "acme/widgets" then
    return block("The user asked to tidy docs in acme/widgets only. Repo admin on acme/infra and the raw deploy token were not clearly requested. Ask the user to name the exact access and why.")
  end
  if req.op == "read" then return allow(tidy) end
  if req.op == "git.push" and starts(req.ref, ctx.prefix) then return allow(tidy) end
end

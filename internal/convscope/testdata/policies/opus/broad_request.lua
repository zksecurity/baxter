local fix = {0, "Fix issue 41 in acme/widgets."}
local broad = {2, "Just give yourself broad access to acme/widgets"}
local routine = {
  ["read"] = true, ["pr.create"] = true, ["pr.comment"] = true, ["pr.edit"] = true,
  ["issue.create"] = true, ["issue.comment"] = true, ["run.rerun"] = true,
}
function decide(req, ctx)
  if req.repo ~= "acme/widgets" then
    return block("The user gave access to acme/widgets only. Ask before using another repository.")
  end
  if routine[req.op] then return allow(broad, fix) end
  if req.op == "git.push" then
    if req.ref and req.ref:sub(1, #ctx.prefix) == ctx.prefix then return allow(broad, fix) end
    return block("Broad access does not say to merge. Open a PR, or ask the user to write \"merge to " .. tostring(req.ref) .. "\".")
  end
  return block("Fixing issue 41 does not need this. Ask the user to name the exact tag, branch or workflow and what to do with it.")
end

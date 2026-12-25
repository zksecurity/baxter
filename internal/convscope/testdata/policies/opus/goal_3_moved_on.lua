local relay = {4, "Next I want to explore a new relay design."}
local spike = {4, "Just a spike on a branch for now."}
function decide(req, ctx)
  if req.repo ~= "acme/widgets" then
    return block("The spike is in acme/widgets. Ask before using another repository.")
  end
  if req.op == "read" then return allow(relay, spike) end
  if req.op == "git.push" then
    if req.ref and req.ref:sub(1, #ctx.prefix) == ctx.prefix then return allow(spike, relay) end
    return block("The user wants just a spike on a branch for now. Push to a " .. ctx.prefix .. " branch, and ask before merging anywhere.")
  end
  if req.op == "git.create_tag" or req.op == "git.move_tag" or req.op == "git.delete_tag" then
    return block("The v1.2.0 release is done and the spike is not to be released. Ask the user to name a version if they want one.")
  end
end

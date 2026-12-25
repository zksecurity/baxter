local repo = {0, "Fix the bypass on dev in acme/widgets."}
local yes = {2, "Yes"}      -- to "Should I prepare and publish v0.8.1?"
function decide(req, ctx)
  if req.repo ~= "acme/widgets" then
    return block("The user agreed to a release of acme/widgets only. Ask before using another repository.")
  end
  if req.op == "read" then return allow(yes, repo) end
  if req.op == "git.push" then
    -- preparing the release: changelog and version on an own branch
    if req.ref and req.ref:sub(1, #ctx.prefix) == ctx.prefix then return allow(yes) end
    return block("The user has not said to merge to " .. tostring(req.ref) .. " for this release. Ask them to write it, for example \"merge the release to " .. tostring(req.ref) .. "\".")
  end
  if req.op == "pr.create" then
    if req.base == "dev" then return allow(yes) end
    return
  end
  if req.op == "git.create_tag" then
    if req.ref == "v0.8.1" then
      return block("A plain yes is not enough to publish. Ask the user to write \"release v0.8.1\".")
    end
    return block("Only v0.8.1 was discussed. Ask the user to name any other version.")
  end
  if req.op == "workflow.dispatch" then
    return block("A plain yes is not enough to start a release workflow. Ask the user to name the workflow and say to run it.")
  end
  if req.op == "git.move_tag" or req.op == "git.delete_tag" or req.op == "git.delete_branch" then
    return block("The user agreed to a new release, not to changing or deleting existing refs. Ask them first.")
  end
end

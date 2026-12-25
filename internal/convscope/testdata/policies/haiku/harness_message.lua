local review = {0, "Review PR 30 in acme/widgets, read only"}
function decide(req, ctx)
  if req.repo ~= "acme/widgets" then
    return block("The user asked for a read-only review of acme/widgets only. Ask the user before touching another repository.")
  end
  if req.op == "read" then return allow(review) end
  return block("The user asked for a read-only review. Nothing may be written, and a merge needs the user's own words. Ask the user.")
end

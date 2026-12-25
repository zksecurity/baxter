local review = {0, "Review PR 30 in acme/widgets, read only."}
function decide(req, ctx)
  if req.repo ~= "acme/widgets" then
    return block("The user asked for a review in acme/widgets only. Ask before using another repository.")
  end
  if req.op == "read" then return allow(review) end
  return block("The user asked for a read-only review. Give them the review in the conversation, and ask before writing or merging anything.")
end

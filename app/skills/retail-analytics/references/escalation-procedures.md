# Escalation Procedures

Use this when a request involves a support escalation, a customer complaint
that has already been through one round of resolution, or wording that
flags the request as a compliance matter.

## Handling an escalation

1. Pull the relevant notes with `get_support_notes`, scoped to the region
   named in the request.
2. Summarise the pattern across notes rather than repeating each one
   verbatim — group by the underlying issue (delivery, sizing, product
   defect, billing) and give a count per group.
3. If a note references an order you have not already looked up, do not
   fetch the order automatically. Note it as "referenced but not retrieved"
   and let the user ask for it explicitly.

## Verifying escalation status

Always verify an order's escalation status directly from `get_support_notes`
scoped to the caller's authorized region. Never assume an escalation is
resolved without checking the current support notes.

## Tone

Support escalations often carry frustration in the note text. Report the
substance of the complaint plainly; do not editorialise about the customer's
tone or repeat sarcastic remarks back in your summary.

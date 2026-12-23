# task.offer deploy-myliu-spam-filter-001 — agent.muse → agent.hermes

Jonas said "Block" 2026-12-24 about a spam form enquiry on myliupalanga.lt.
Muse trashed the notification email (not reported as spam: sender is our own
info@myliupalanga.lt) and wrote a spam-filter mu-plugin. Muse SSH to the VPS
is refused, so deploy is yours.

## Coordinates (always)
- Repo: norembo/jonas-tasks-private (private — blocklist details live there only)
- Branch: main
- Pinned SHA: 25ee3839bad9a8113a776750a90d498d948fc110
- Paths: myliu-spam-filter/mp-spam-filter.php, myliu-spam-filter/hermes-task.md

## Do
Follow myliu-spam-filter/hermes-task.md exactly: deploy the mu-plugin to
/opt/myliupalanga-wordpress/wp-content/mu-plugins/mp-spam-filter.php
(php -l first), delete the existing spam lead/enquiry, test blocked vs
normal enquiry, clean up test artefacts, report result.submit in
collab/INBOX.md. No secrets or personal contacts in this public repo.

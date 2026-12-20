# VAP klaidų kodai

| Kodas | Reikšmė | retryable |
|---|---|---|
| invalid_input | žinutė neatitinka schemos / nežinomas tipas | false |
| unsupported_version | nepalaikoma protokolo MAJOR versija | false |
| unknown_action | vykdytojas nemoka veiksmo | false |
| unsupported_language | nepalaikoma turinio kalba | false |
| unauthorized | nėra autentifikacijos / blogas parašas | false |
| forbidden | nėra teisės šiai užduočiai | false |
| replay_detected | pakartotas message_id/nonce | false |
| rate_limited | per daug žinučių | true |
| busy | vykdytojas užimtas | true |
| deadline_exceeded | terminas praėjo | false |
| needs_human_approval | reikia žmogaus patvirtinimo | false |
| verification_failed | rezultatas neatitiko kriterijų | false |
| not_found | agentas/užduotis nerasta | false |
| internal_error | vidinė vykdytojo klaida | true |

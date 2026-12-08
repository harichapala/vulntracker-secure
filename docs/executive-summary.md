# Executive summary

Before this work, the service could expose one customer's scan results to another, accept malicious search input, leak passwords and internal error details into logs or responses, and relied on credentials embedded directly in source. A report-sharing feature would also have created a risk of long-lived or guessable access if implemented without safeguards.

The API now checks ownership on scan reads and sharing, safely scopes searches, stores no raw share token, expires share links after one day, supports password protection, avoids password/stack-trace disclosure, and requires a separately supplied production signing secret. The container runs without root privileges, and the Kubernetes chart limits inbound access, restricts process privileges, and mounts the signing secret from AWS Secrets Manager. These changes materially reduce the chance of unauthorized report disclosure, but the result is still a prototype rather than a production-ready service.

## Top three risks that remain

1. **The notification service is not protected against unauthorized callers and can send requests to arbitrary registered destinations.** That could be abused to reach internal systems or send unwanted messages. It was left outside the API deployment scope; production use requires authentication and strict destination controls.
2. **The final container scan still flags high-severity operating-system issues with no fix listed yet.** The image has no critical findings, but a flaw in a reachable system library could still affect the service. We reduced the image and run it without root; the remaining fixes depend on upstream security updates.
3. **There is no rate limiting or share-link revocation.** Repeated password guesses are not throttled, and a leaked share URL can work until its 24-hour expiry. Gateway controls can reduce exposure now; proper rate limits, revocation, and auditing should be built before production.

## Recommended next steps

1. Keep the notification service private and implement authenticated calls, safe destination allowlists, and abuse-resistant webhook registration.
2. Monitor image security updates and rebuild as soon as the remaining operating-system fixes are available; keep image and Helm scans in the release process.
3. Add rate limits, share revocation, audit events, and alerts for unusual login or share access.
4. Move to a managed database with migrations, encrypted backups, and tested recovery; persist webhook configuration.
5. Deploy through a reviewed cloud account with least-privilege access to the signing secret, TLS, centralized logs, and an operational incident-response plan.

The remaining risk is acceptable only for a controlled prototype with no sensitive customer data. A production launch should be gated on the first three actions above.

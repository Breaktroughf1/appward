# Security policy

Please report vulnerabilities privately using GitHub's **Report a vulnerability** button on this repository. We aim to acknowledge reports within 3 working days and to fix high and critical issues within 30 days.

In scope:

- Secrets printed unredacted.
- Probes that write, send unexpected methods, or contact hosts outside the provider patterns.
- Archive handling problems: zip bombs, excessive memory use.
- Detection bypasses for credential types Appward claims to cover.

False positives and false negatives are welcome as ordinary issues. Do not include real secrets in issues.

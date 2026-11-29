# Publish this ready-to-use repository to GitHub

## Option A — Git command line (recommended)

1. Create a **new empty** repository using GitHub's web UI: [New repository](https://github.com/new). Suggested name: `esigelec-lab5-wazuh-siem`.
2. **Start as Private** while checking all screenshots and files. Do **not** preselect README, `.gitignore` or license because this directory already contains them.
3. Extract the provided ZIP to a local folder (Windows PC or Ubuntu). Open a terminal **inside `esigelec-lab5-wazuh-siem`**.
4. Run (replace `YOUR_GITHUB_USERNAME` with your own login):

```bash
git init
git branch -M main
git add .
git status --short                  # REVIEW every staged path
git diff --cached --name-only      # Confirm no credentials, keys, or live ossec.conf
git commit -m "Document ESIGELEC Lab 5 Wazuh SIEM and evidence"
git remote add origin https://github.com/YOUR_GITHUB_USERNAME/esigelec-lab5-wazuh-siem.git
git push -u origin main
```

GitHub asks you to authenticate using your credential manager, browser, SSH or approved token mechanism. **Never paste authentication tokens into this chat.**

## Option B — GitHub web upload

Create a private empty repository, then use **Add file → Upload files**. Web upload may not handle entire directory trees or large batches as conveniently as Git; Option A is more reproducible.

## Required security review before publishing

- [ ] No Gmail App Passwords or real `gmail.json` file.
- [ ] No `wazuh-install-files.tar`, private key or generated certificate.
- [ ] No complete `/var/ossec/etc/ossec.conf` or private log archives.
- [ ] Gmail screenshot sender address has been redacted.
- [ ] Review all screenshots for private details before changing repository visibility.
- [ ] Distinguish observed from expected results in the report.
- [ ] Instructor approval for Wazuh Indexer/Dashboard substitution if exact ELK is required.

If a password has accidentally been committed, revoke it immediately. Deleting a file in a newer commit is not enough to purge secret material from Git history.

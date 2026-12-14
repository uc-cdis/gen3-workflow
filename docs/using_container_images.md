TODO try it in dev

# Using your own container images

Workflow tasks can only run images that have been approved. This guide explains how to push your own image, check its status, and use it once it is approved.

> [!TIP]
This guide focuses on pushing images. For specific instructions on how to build a compliant image, refer to [this documentation](https://uc-cdis.github.io/BRH-documentation/nextflow-create-docker/#prerequisites).

Overview:
1. You push your image to your own "staging" repository.
2. The image is scanned automatically. If it passes, it is moved to your "approved" repository.
3. You use the approved image in your workflow.

## Before you start

Prerequisites:
- Docker, `curl` and `jq`
- [Access to push images to Gen3](authorization.md#container-images). If you get a "Permission denied" error below, contact your support team.

Set the `GEN3_URL` variable to the URL of your Gen3 Commons:

```bash
export GEN3_URL=https://<commons hostname>
```

## 1. Get an access token

Download an API key from the Profile page of your Commons, save it as `credentials.json`, then use it to obtain a Gen3 access token:

```bash
export ACCESS_TOKEN=$(curl -s -X POST "${GEN3_URL}/user/credentials/api/access_token" \
  -H "Content-Type: application/json" \
  -d "{\"api_key\": \"$(jq -r .api_key credentials.json)\"}" | jq -r .access_token)
```

## 2. Get credentials to push

```bash
curl -s -X POST "${GEN3_URL}/workflows/images/credentials" \
  -H "Authorization: Bearer ${ACCESS_TOKEN}" > push_credentials.json

export REGISTRY=$(jq -r .registry push_credentials.json)
export REPO=$(jq -r .repository_uri push_credentials.json)
jq -r .expires_at push_credentials.json   # when these credentials expire
```

This creates your staging repository the first time you call it. You can call it again at any time to get new credentials.

## 3. Log in to Docker and push your image

```bash
jq -r .password push_credentials.json | \
  docker login --username AWS --password-stdin ${REGISTRY}

docker tag <local image>:<local tag> ${REPO}:<tag>
docker push ${REPO}:<tag>
```

Pushing a tag that already exists replaces it. Use a different tag for each version (`1.0`, `1.1`...) if you wish to keep earlier versions.

> [!IMPORTANT]
Only one repository is made available per user, and users do not have control over the repository name or the image name. You can differentiate your images through the tag; for example `<your repo>:my-python-image-1.0` and `<your repo>:my-r-image-1.3`.

If the push fails with `denied` or `no basic auth credentials`, your credentials have expired: repeat steps 2 and 3.

> [!TIP]
Layers that were already pushed are not uploaded again, so if your credentials expire during a push, Docker will automatically resume the push where it was interrupted.

## 4. Check the status of your images

Gen3 runs a security scan on the image. Typically, the scanning completes within a couple hours; however it takes longer for larger images with more layers. If it is security-compliant, the image is moved to your "approved" ECR repository from where the container can be run.

If there are problems that make the image non-compliant with security requirements, a report of the vulnerabilities is provided to the user for remediation and resubmission. Users are responsible for resolving image vulnerabilities and resubmitting for scanning.

Check the status of your images:

```bash
curl -s "${GEN3_URL}/workflows/images" -H "Authorization: Bearer ${ACCESS_TOKEN}" | \
  jq -r '.images[] | [.repository, .tag, .scan_status, .repository_uri] | @tsv'
```

Each image is listed as `staging` (pushed, not usable yet) or `approved` (usable in workflows), along with its scan status. TODO update this if the scan status cannot be returned to users

## 5. Use an approved image in a workflow

Once an image is listed as `approved`, you can use it as the image of your workflow tasks.

## Deleting an image

You can delete an image from your staging repository:

```bash
curl -s -X DELETE "${GEN3_URL}/workflows/images/<tag>" \
  -H "Authorization: Bearer ${ACCESS_TOKEN}"
```

> [!NOTE]
Approved images current cannot be deleted through this endpoint.

> [!NOTE]
For security reasons, both staging and approved images are deleted automatically after a while, so keep your own copy.
TODO add details once checked with security

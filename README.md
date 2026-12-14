# Gen3 Workflow Service

![version](https://img.shields.io/github/release/uc-cdis/gen3-workflow.svg) [![Apache license](http://img.shields.io/badge/license-Apache-blue.svg?style=flat)](LICENSE) [![Coverage Status](https://coveralls.io/repos/github/uc-cdis/gen3-workflow/badge.svg?branch=master)](https://coveralls.io/github/uc-cdis/gen3-workflow?branch=master)

Gen3-Workflow exposes a [GA4GH TES](https://editor.swagger.io/?url=https://raw.githubusercontent.com/ga4gh/task-execution-schemas/develop/openapi/task_execution_service.openapi.yaml) API.

The server is built with [FastAPI](https://fastapi.tiangolo.com/) and packaged with [Poetry](https://poetry.eustace.io/).

## Key documentation

The documentation can be browsed in the [docs](docs) folder, and key documents are linked below.

* For Gen3 Commons users
  * [Detailed API Documentation](http://petstore.swagger.io/?url=https://raw.githubusercontent.com/uc-cdis/gen3-workflow/master/docs/openapi.yaml)
  * [Authorization](docs/authorization.md)
  * [Using your own container images](docs/using_container_images.md)
* For Gen3 Commons administrators
  * [Deployment to a Gen3 instance](docs/gen3-deployment.md)
  * [Helm chart architecture](docs/helm_chart_architecture.md)
* For Gen3 developers and contributors
  * [Local installation](docs/local_installation.md)
  * [Architecture](docs/architecture.md)
  * [Secrets in TES tasks](docs/secrets.md)
  * [S3 interaction](docs/s3.md)

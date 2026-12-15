import time
from typing import List, Tuple

from botocore.exceptions import ClientError

from gen3workflow import logger
from gen3workflow.aws import clients
from gen3workflow.aws.aws_utils import (
    create_or_update_iam_role,
    get_tags_for_cost_tracking,
)
from gen3workflow.config import config

# NFS port used for all communication between EKS pods and S3 Files mount targets.
NFS_PORT = 2049

# Map of bucket name to S3Files file system ID. The stored file systems are assumed to be
# up to date. This is cached in-process to avoid making AWS calls on every /storage/setup call.
# To update an existing file system, the app must be restarted to clear this cache.
# NOTE: Support for an API-triggered file system refresh could be implemented by simply removing
# the targeted file system from the cache.
UP_TO_DATE_FILE_SYSTEM_CACHE: dict[str, str] = {}

# --------------------------------------------------------------------------- #
# File system management
# --------------------------------------------------------------------------- #


def get_s3_files_system(bucket_name: str) -> str | None:
    """
    Look up an existing S3 Files file system for the given bucket.

    Args:
        bucket_name: name of the source S3 bucket.

    Returns:
        The file system ID (if exists).
    """
    bucket_arn = f"arn:aws:s3:::{bucket_name}"
    logger.debug(
        f"Checking for an existing S3 Files file system for bucket '{bucket_name}'..."
    )

    try:
        paginator = clients.s3files_client.get_paginator("list_file_systems")
        for page in paginator.paginate():
            for fs in page.get("fileSystems", []):
                if fs.get("bucket") == bucket_arn:
                    fs_id = fs["fileSystemId"]
                    logger.debug(
                        f"Found existing S3 Files file system '{fs_id}' (state: {fs['status']})"
                    )
                    return fs_id
    except ClientError as e:
        logger.error(
            f"Failed to list S3 Files file systems: {e.response['Error']['Message']}"
        )
        raise

    return None


class FileSystemNotFoundError(Exception):
    """Raised when the file system does not exist."""


def get_filesystem_status(file_system_id: str) -> tuple[str | None, str | None]:
    """
    Fetch the status of an S3 Files file system.

    Args:
        file_system_id: The ID of the file system to check.

    Returns:
        A tuple of (status, status_message):
        - (status, status_message) on success, e.g. ("AVAILABLE", None)
        - (None, error_message) if the file system doesn't exist or the
            lookup fails.

    Raises: Exception if file system is not available or could not be retrieved.
    """
    if not file_system_id:
        raise ValueError("file_system_id must not be empty")

    try:
        fs = clients.s3files_client.get_file_system(fileSystemId=file_system_id)
        return fs.get("status"), fs.get("statusMessage")
    except clients.s3files_client.exceptions.ResourceNotFoundException:
        logger.debug(f"File system with file_system_id={file_system_id} does not exist")
        raise FileSystemNotFoundError(
            f"File system with file_system_id={file_system_id} does not exist"
        )
    except ClientError as e:
        logger.debug(
            f"Client error while retrieving file system with file_system_id={file_system_id} : {e}"
        )
        raise


def get_mount_target_status(file_system_id: str):
    """
    # TODO: -- https://ctds-planx.atlassian.net/browse/MIDRC-1321
    # list mount targets and get their statuses, and unify into a single
    # usable status (e.g. "ready" only once all expected mount targets
    # are in an available state).

    # Note: We assume new AZs are not added to the node after initial bucket setup?
    # Filesystem may need new mount targets in these AZs if they are ever created.
    """
    mount_targets = list_mount_targets_for_file_system(file_system_id)

    return "Not ready"


def get_s3files_setup_status(filesystem_id):
    """
    #TODO: -- https://ctds-planx.atlassian.net/browse/MIDRC-1321
    # This orchestrates both filesystem status and mount target statuses
    and informs whether or not this storage setup is ready to use or not.
    """
    fs_status = get_filesystem_status(file_system_id=filesystem_id)
    mt_status = get_mount_target_status(filesystem_id)

    # For a very brief moment when filesystem is created but mount targets are not created,
    # mt_status would result in an empty list, this status endpoint must still return
    # NOT ready (or maybe 'provisioning') in that case.
    return "Not ready"


def _get_or_create_file_system(
    bucket_name: str, role_arn: str, principal_id: str
) -> Tuple[str, bool]:
    """
    Create or return an existing S3 Files file system for the given bucket.

    Args:
        bucket_name: name of the source S3 bucket.
        role_arn: ARN of the IAM role S3 Files assumes to sync with the bucket.

    Returns:
        Tuple (str, bool): The file system ID and whether it was just created (true if new, false
            if it already existed).
    """
    file_system_id = get_s3_files_system(bucket_name)
    is_new = False
    if not file_system_id:
        bucket_arn = f"arn:aws:s3:::{bucket_name}"
        try:
            response = clients.s3files_client.create_file_system(
                bucket=bucket_arn, roleArn=role_arn
            )
            file_system_id = response["fileSystemId"]
            is_new = True
            logger.debug(
                f"Created new S3 Files file system '{file_system_id}' for bucket '{bucket_name}'"
            )
        except ClientError as e:
            logger.error(
                f"Failed to create S3 Files file system for bucket '{bucket_name}': {e.response['Error']['Message']}"
            )
            raise

    # Update the file system tags - this could be done during `create_file_system` but this way is
    # easier, to update existing file systems. Not checking whether tags need to be updated since
    # `UP_TO_DATE_FILE_SYSTEM_CACHE` already avoids making excessive AWS calls.
    try:
        clients.s3files_client.tag_resource(
            resourceId=file_system_id,
            tags=get_tags_for_cost_tracking(
                principal_id, role_owner="s3files", format="lowercase"
            ),
        )
    except ClientError as e:
        if e.response["Error"]["Code"] != "ConcurrentModification":
            raise
        logger.warning(
            f"ConcurrentModification error while tagging file system '{file_system_id}'. Skipping tag update and proceeding"
        )

    return file_system_id, is_new


# --------------------------------------------------------------------------- #
# Mount target management
# --------------------------------------------------------------------------- #


def create_mount_target_for_file_system(
    file_system_id: str, subnet_id: str, mount_target_sg_id: str
) -> None:
    """
    Create a mount target for the given file system in the given subnet.

    Args:
        file_system_id: the S3 Files file system to attach the mount target to.
        subnet_id: subnet where the mount target's ENI will be created in.
        mount_target_sg_id: security group to attach to the mount target's ENI.
    """
    try:
        response = clients.s3files_client.create_mount_target(
            fileSystemId=file_system_id,
            subnetId=subnet_id,
            securityGroups=[mount_target_sg_id],
        )
        logger.info(
            "Created mount target %s in subnet %s (status=%s)",
            response.get("mountTargetId"),
            subnet_id,
            response.get("status"),
        )
    except ClientError as exc:
        logger.error("Failed to create mount target in subnet %s: %s", subnet_id, exc)
        raise


def list_mount_targets_for_file_system(file_system_id: str) -> list[dict]:
    """
    List all mount targets currently provisioned for a file system.

    Returns:
        A flat list of mount target dicts
        [{
            'mountTargetId': 'string',
            'availabilityZoneId': 'string',
            'fileSystemId': 'string',
            'status': 'available'|'creating'|'deleting'|'deleted'|'error'|'updating',
            'statusMessage': 'string',
            'ipv4Address': 'string',
            'ipv6Address': 'string',
            'networkInterfaceId': 'string',
            'ownerId': 'string',
            'subnetId': 'string',
            'vpcId': 'string'
        },..]
    }
    """
    mount_targets = []
    try:
        paginator = clients.s3files_client.get_paginator("list_mount_targets")
        for page in paginator.paginate(fileSystemId=file_system_id):
            mount_targets.extend(page.get("mountTargets", []))
    except ClientError as e:
        logger.error(
            f"Failed to list mount targets for {file_system_id=}: {e.response['Error']['Message']}"
        )
        raise
    return mount_targets


# --------------------------------------------------------------------------- #
# Networking / security groups
# --------------------------------------------------------------------------- #


def _get_vpc_id() -> str:
    """
    Return the VPC ID the EKS cluster's nodes run in. Used to determine which VPC
    the S3 Files mount targets should be created in.
    """
    cluster = clients.eks_client.describe_cluster(name=config["EKS_CLUSTER_NAME"])
    return cluster["cluster"]["resourcesVpcConfig"]["vpcId"]


def _get_available_az_to_subnet(discovery_tag: str) -> dict[str, str]:
    """
    Get one subnet ID per AZ where EKS pods can be scheduled, so that one S3 Files
    mount target can be created per AZ.
    """
    subnets = clients.ec2_client.describe_subnets(
        Filters=[{"Name": "tag:karpenter.sh/discovery", "Values": [discovery_tag]}],
    )["Subnets"]
    return {subnet["AvailabilityZoneId"]: subnet["SubnetId"] for subnet in subnets}


def _get_eks_security_groups() -> List[tuple[str, str]]:
    """
    Return a list of tuples consisting of (sg_id, sg_name) for the EKS security group that Karpenter attaches
    to an EKS worker node in this cluster.
    """
    security_groups = clients.ec2_client.describe_security_groups(
        Filters=[{"Name": "group-name", "Values": config["EKS_SECURITY_GROUP_NAMES"]}]
    )["SecurityGroups"]
    return [(group["GroupId"], group["GroupName"]) for group in security_groups]


def _get_or_create_security_groups(vpc_id: str) -> str:
    """
    Ensure the mount target security group exists and has the correct bidirectional
    NFS rules in place against every EKS worker security group:

    | Security group | Rule type | Protocol | Port | Source/destination           |
    |-----------------|-----------|----------|------|-------------------------------|
    | Compute SG      | Outbound  | TCP      | 2049 | Mount target security group   |
    | Mount target SG | Inbound   | TCP      | 2049 | Compute security group        |

    Returns:
        The mount target security group ID.
    """
    compute_security_groups = _get_eks_security_groups()

    mount_target_sg_name = "gen3wf-s3files-mount-target-sg"
    existing = clients.ec2_client.describe_security_groups(
        Filters=[{"Name": "group-name", "Values": [mount_target_sg_name]}]
    )["SecurityGroups"]

    if existing:
        mount_target_sg_id = existing[0]["GroupId"]
        logger.info(
            "Security group '%s' already exists (%s)",
            mount_target_sg_name,
            mount_target_sg_id,
        )
    else:
        response = clients.ec2_client.create_security_group(
            GroupName=mount_target_sg_name,
            Description="S3 Files mount target SG -- allows inbound NFS (2049) from Funnel compute SGs only.",
            VpcId=vpc_id,
        )
        mount_target_sg_id = response["GroupId"]
        logger.info(
            "Created security group '%s' (%s)", mount_target_sg_name, mount_target_sg_id
        )

    # Inbound: mount target SG allows NFS from every compute SG, idempotently.
    try:
        clients.ec2_client.authorize_security_group_ingress(
            GroupId=mount_target_sg_id,
            IpPermissions=[
                {
                    "IpProtocol": "tcp",
                    "FromPort": NFS_PORT,
                    "ToPort": NFS_PORT,
                    "UserIdGroupPairs": [
                        {"GroupId": compute_security_group_id}
                        for compute_security_group_id, _ in compute_security_groups
                    ],
                }
            ],
        )
        logger.info(
            "Authorized inbound TCP/%s on %s (%s) from %s",
            NFS_PORT,
            mount_target_sg_name,
            mount_target_sg_id,
            compute_security_groups,
        )
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") == "InvalidPermission.Duplicate":
            logger.info(
                "Inbound TCP/%s on %s (%s) from %s already exists; skipping.",
                NFS_PORT,
                mount_target_sg_name,
                mount_target_sg_id,
                compute_security_groups,
            )
        else:
            raise

    # Outbound: each compute SG allows NFS to the mount target SG, idempotently.
    for (
        compute_security_group_id,
        compute_security_group_name,
    ) in compute_security_groups:
        try:
            clients.ec2_client.authorize_security_group_egress(
                GroupId=compute_security_group_id,
                IpPermissions=[
                    {
                        "IpProtocol": "tcp",
                        "FromPort": NFS_PORT,
                        "ToPort": NFS_PORT,
                        "UserIdGroupPairs": [{"GroupId": mount_target_sg_id}],
                    }
                ],
            )
            logger.info(
                "Authorized outbound TCP/%s on %s (%s) to %s (%s)",
                NFS_PORT,
                compute_security_group_id,
                compute_security_group_name,
                mount_target_sg_id,
                mount_target_sg_name,
            )
        except ClientError as exc:
            if (
                exc.response.get("Error", {}).get("Code")
                == "InvalidPermission.Duplicate"
            ):
                logger.info(
                    "Outbound TCP/%s on %s (%s) to %s (%s) already exists; skipping.",
                    NFS_PORT,
                    compute_security_group_id,
                    compute_security_group_name,
                    mount_target_sg_id,
                    mount_target_sg_name,
                )
            else:
                raise

    return mount_target_sg_id


# --------------------------------------------------------------------------- #
# IAM roles
# --------------------------------------------------------------------------- #


def _get_or_create_s3_files_bucket_role(
    bucket_name: str, region: str, principal_id: str
) -> str:
    """
    Get or create the IAM role that S3 Files itself assumes to read from / write to
    the source bucket and manage its EventBridge sync rules. This is the `roleArn`
    passed to `create_file_system`.

    NOTE: this is *not* the role attached to compute (EKS nodes) for mounting the
    file system -- that's handled separately.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/s3-files-prereq-policies.html#s3-files-prereq-iam

    Returns:
        str: ARN of the (new or existing) IAM role
    """
    account_id = clients.sts_client.get_caller_identity()["Account"]
    bucket_arn = f"arn:aws:s3:::{bucket_name}"

    trust_policy = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "AllowS3FilesAssumeRole",
                "Effect": "Allow",
                "Principal": {"Service": "elasticfilesystem.amazonaws.com"},
                "Action": "sts:AssumeRole",
                "Condition": {
                    "StringEquals": {"aws:SourceAccount": account_id},
                    "ArnLike": {
                        "aws:SourceArn": f"arn:aws:s3files:{region}:{account_id}:file-system/*"
                    },
                },
            }
        ],
    }

    # NOTE: includes the KMS statement unconditionally. If the kmsEncryptionEnabled is false,
    # this statement is simply unused -- harmless
    role_policy = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "S3BucketPermissions",
                "Effect": "Allow",
                "Action": ["s3:ListBucket", "s3:ListBucketVersions"],
                "Resource": bucket_arn,
                "Condition": {"StringEquals": {"aws:ResourceAccount": account_id}},
            },
            {
                "Sid": "S3ObjectPermissions",
                "Effect": "Allow",
                "Action": [
                    "s3:AbortMultipartUpload",
                    "s3:DeleteObject*",
                    "s3:GetObject*",
                    "s3:List*",
                    "s3:PutObject*",
                ],
                "Resource": f"{bucket_arn}/*",
                "Condition": {"StringEquals": {"aws:ResourceAccount": account_id}},
            },
            {
                "Sid": "UseKmsKeyWithS3Files",
                "Effect": "Allow",
                "Action": [
                    "kms:GenerateDataKey",
                    "kms:Encrypt",
                    "kms:Decrypt",
                    "kms:ReEncryptFrom",
                    "kms:ReEncryptTo",
                ],
                "Condition": {
                    "StringLike": {
                        "kms:ViaService": f"s3.{region}.amazonaws.com",
                        "kms:EncryptionContext:aws:s3:arn": [
                            bucket_arn,
                            f"{bucket_arn}/*",
                        ],
                    }
                },
                "Resource": f"arn:aws:kms:{region}:{account_id}:*",
            },
            {
                "Sid": "EventBridgeManage",
                "Effect": "Allow",
                "Action": [
                    "events:DeleteRule",
                    "events:DisableRule",
                    "events:EnableRule",
                    "events:PutRule",
                    "events:PutTargets",
                    "events:RemoveTargets",
                ],
                "Condition": {
                    "StringEquals": {
                        "events:ManagedBy": "elasticfilesystem.amazonaws.com"
                    }
                },
                "Resource": ["arn:aws:events:*:*:rule/DO-NOT-DELETE-S3-Files*"],
            },
            {
                "Sid": "EventBridgeRead",
                "Effect": "Allow",
                "Action": [
                    "events:DescribeRule",
                    "events:ListRuleNamesByTarget",
                    "events:ListRules",
                    "events:ListTargetsByRule",
                ],
                "Resource": ["arn:aws:events:*:*:rule/*"],
            },
        ],
    }

    return create_or_update_iam_role(
        principal_id=principal_id,
        # TODO: Make role_name such that it is under 64 characters
        role_name=f"{bucket_name}-s3files-role",
        role_description=f"Role assumed by S3 Files to sync with bucket '{bucket_name}'",
        role_owner="s3files",
        trust_policy=trust_policy,
        role_policy_name="S3FilesBucketAccess",
        role_policy=role_policy,
    )


# ---------
# Wait for resource creation
# S3Files client does not have any built-in waiters as of yet.
# Writing custom waiters for our use case.
# ----------


def wait_for_file_system_ready(
    fs_id: str,
    timeout_seconds: int = 600,
    poll_interval_seconds: int = 2,
    max_consecutive_failure_tolerance: int = 3,
):
    """
    Waits for file system to be ready.

    Raises: Exception if file system could not be created.
    """

    start_time = time.monotonic()
    consecutive_failures = 0
    fs_status = None
    status_message = None

    while True:
        elapsed = time.monotonic() - start_time
        if elapsed > timeout_seconds:
            timeout_msg = f"Timed out after {elapsed:.0f}s waiting for filesystem `{fs_id}` to become ready (last status: {fs_status!r}, reason: {status_message!r})."
            logger.debug(timeout_msg)
            raise TimeoutError(timeout_msg)
        try:
            fs_status, status_message = get_filesystem_status(fs_id)
            consecutive_failures = 0
        except FileSystemNotFoundError as e:
            # Not a transient error so not continuing to poll.
            raise
        except Exception as e:
            consecutive_failures += 1
            logger.debug(
                f"Lookup failed for filesystem `{fs_id}` "
                f"({consecutive_failures}/{max_consecutive_failure_tolerance}): {e}"
            )
            if consecutive_failures >= max_consecutive_failure_tolerance:
                raise

        if fs_status and fs_status not in ["creating", "updating"]:
            break

        logger.debug(f"Waiting for Filesystem `{fs_id}`to be ready.")
        time.sleep(poll_interval_seconds)

        if status_message:
            logger.debug(
                f"Filesystem `{fs_id}` is currently in {fs_status=} with {status_message=}"
            )

    if fs_status != "available":
        raise Exception(f"Failed to create file system.\nReason: {status_message}")
    logger.debug(f"Filesystem: `{fs_id}` ready.")


# --------------------------------------------------------------------------- #
# Orchestration
# --------------------------------------------------------------------------- #


def setup_s3_filesystem(bucket_name: str, principal_id: str) -> Tuple[str, bool]:
    """
    Ensure an S3 Files file system exists for `bucket_name`

    Returns:
        Tuple (str, bool): The file system ID and whether it was just created (true if new, false
            if it already existed).
    """
    if bucket_name in UP_TO_DATE_FILE_SYSTEM_CACHE:
        return UP_TO_DATE_FILE_SYSTEM_CACHE[bucket_name], False

    region = config["USER_BUCKETS_REGION"]
    role_arn = _get_or_create_s3_files_bucket_role(
        bucket_name=bucket_name, region=region, principal_id=principal_id
    )

    file_system_id, is_new = _get_or_create_file_system(
        bucket_name, role_arn=role_arn, principal_id=principal_id
    )
    UP_TO_DATE_FILE_SYSTEM_CACHE[bucket_name] = file_system_id
    return file_system_id, is_new


def provision_mount_targets(file_system_id: str):
    """
    Provisions one mount target per AZ where the EKS cluster's nodes can run in,
    and the security groups needed for pods to reach those mount targets over NFS.
    """
    available_az_to_subnet_mapping = _get_available_az_to_subnet(
        discovery_tag=config["EKS_CLUSTER_NAME"]
    )

    wait_for_file_system_ready(file_system_id)
    mount_targets = list_mount_targets_for_file_system(file_system_id)

    # ASSUMPTION: this implementation currently requires the S3 bucket and the EKS
    # cluster to be in the same AWS region. We derive the mount target VPC from the
    # current compute environment (EKS cluster's VPC), which only works because the
    # S3 Files file system and its mount targets are expected to live in that same
    # region/VPC as the cluster.
    #
    # TODO: Support buckets in a different region than compute. This will require:
    #   1. Resolving the VPC (and mount target subnets) in the BUCKET's region rather
    #      than assuming it's the same as the compute VPC.
    #   2. Setting up cross-region connectivity (VPC peering or Transit Gateway)
    #      between the compute VPC and the bucket-region VPC, including route table
    #      updates on both sides.
    #   3. Allowing inbound NFS (TCP 2049) from EKS node/pod security group on the mount
    #      target security group in the bucket's region.
    mount_target_vpc_id = _get_vpc_id()

    mount_target_sg_id = _get_or_create_security_groups(vpc_id=mount_target_vpc_id)

    # Create new m.t.s of this file system ID for each missing az from the az_to_subnet_dict
    az_with_mount_targets = {mt["availabilityZoneId"] for mt in mount_targets}
    for az, subnet_id in available_az_to_subnet_mapping.items():
        if az in az_with_mount_targets:
            continue
        create_mount_target_for_file_system(
            file_system_id=file_system_id,
            subnet_id=subnet_id,
            mount_target_sg_id=mount_target_sg_id,
        )
    return file_system_id


class DeleteFileSystemError(Exception):
    """Raised when file system or mount target deletion fails or times out."""


def delete_file_system(
    fs_id: str,
    poll_interval_seconds: float = 5.0,
    timeout_seconds: float = 300.0,
) -> None:
    """
    Delete a file system and all of its mount targets.

    Mount targets must be fully deleted before the file system itself can
    be deleted, so this:
    1. Lists all mount targets for the file system.
    2. Issues a delete for each one.
    3. Polls until all mount targets are gone.
    4. Deletes the file system.

    Args:
        fs_id: The ID of the file system to delete.
        poll_interval_seconds: How long to wait between polls while
            waiting for mount targets to finish deleting.
        timeout_seconds: Max time to wait for mount targets to be deleted
            before giving up.

    Raises:
        DeleteFileSystemError: If mount target or file system deletion
            fails, or if mount targets don't finish deleting in time.
    """
    if not fs_id:
        raise DeleteFileSystemError("fs_id must not be empty")
    logger.info(f"Deleting file system {fs_id} and all mount targets...")
    # 1. List all mount targets for this file system.
    mount_targets = list_mount_targets_for_file_system(fs_id)

    mount_target_ids = [mt["mountTargetId"] for mt in mount_targets]

    # 2. Issue delete for each mount target.
    for mt_id in mount_target_ids:
        try:
            clients.s3files_client.delete_mount_target(mountTargetId=mt_id)
        except clients.s3files_client.exceptions.ResourceNotFoundException:
            # Already gone, e.g. deleted concurrently — fine to continue.
            continue
        except ClientError as e:
            raise DeleteFileSystemError(f"Failed to delete mount target {mt_id}: {e}")

    # 3. Poll until all mount targets are actually deleted.
    if mount_target_ids:
        deadline = time.monotonic() + timeout_seconds
        while True:

            remaining = list_mount_targets_for_file_system(fs_id)
            print(f"{len(remaining)} mount targets remaining...")
            if not remaining:
                break

            errored = [
                mt["mountTargetId"] for mt in remaining if mt["status"] == "error"
            ]
            if errored:
                raise DeleteFileSystemError(
                    f"Mount target(s) entered error state during deletion: {', '.join(errored)}"
                )

            if time.monotonic() >= deadline:
                stuck = [mt["mountTargetId"] for mt in remaining]
                raise DeleteFileSystemError(
                    f"Timed out after {timeout_seconds}s waiting for mount targets "
                    f"to delete: {', '.join(stuck)}"
                )

            time.sleep(poll_interval_seconds)

    # 4. Delete the file system itself.
    try:
        clients.s3files_client.delete_file_system(fileSystemId=fs_id)
    except clients.s3files_client.exceptions.ResourceNotFoundException:
        # Already gone — treat as success.
        return
    except ClientError as e:
        raise DeleteFileSystemError(f"Failed to delete file system {fs_id}: {e}")

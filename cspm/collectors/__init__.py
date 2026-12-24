from cspm.collectors.aws import AWSCollector
from cspm.collectors.azure import (
    AzureCollector,
    AzureNSGCollector,
    AzureRoleAssignmentCollector,
    AzureStorageCollector,
    NetworkSecurityGroupCollector,
    NSGCollector,
    RoleAssignmentCollector,
    StorageAccountCollector,
)
from cspm.collectors.base import BaseCollector
from cspm.collectors.cloudtrail import CloudTrailCollector
from cspm.collectors.ec2 import (
    AWSAccountCollector,
    EC2InstanceCollector,
    EC2SecurityGroupCollector,
    SecurityGroupCollector,
    VPCCollector,
)
from cspm.collectors.iam import IAMCollector
from cspm.collectors.rds import RDSCollector
from cspm.collectors.s3 import S3Collector

__all__ = [
    "AWSAccountCollector",
    "AWSCollector",
    "AzureCollector",
    "AzureNSGCollector",
    "AzureRoleAssignmentCollector",
    "AzureStorageCollector",
    "BaseCollector",
    "CloudTrailCollector",
    "EC2InstanceCollector",
    "EC2SecurityGroupCollector",
    "IAMCollector",
    "NetworkSecurityGroupCollector",
    "NSGCollector",
    "RDSCollector",
    "RoleAssignmentCollector",
    "S3Collector",
    "SecurityGroupCollector",
    "StorageAccountCollector",
    "VPCCollector",
]

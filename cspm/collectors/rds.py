import logging
from botocore.exceptions import ClientError

from cspm.collectors.base import BaseCollector
from cspm.models import Resource

logger = logging.getLogger(__name__)


class RDSCollector(BaseCollector):
    target_resource_types = {"rds_instance"}

    def collect(self) -> list[Resource]:
        if self.is_fixture():
            return self.load_fixture()

        rds = self.get_client("rds")
        try:
            resp = rds.describe_db_instances()
        except ClientError as e:
            logger.warning("Failed to describe DB instances: %s", e)
            return []

        resources: list[Resource] = []
        for db in resp.get("DBInstances", []):
            db_id: str = db["DBInstanceIdentifier"]
            arn: str = db.get("DBInstanceArn", f"arn:aws:rds:{self.region_name}::db:{db_id}")
            tags = {t["Key"]: t["Value"] for t in db.get("TagList", [])}

            resources.append(
                Resource(
                    id=arn,
                    provider="aws",
                    type="rds_instance",
                    name=db_id,
                    region=self.region_name,
                    config={
                        "engine": db.get("Engine", ""),
                        "publicly_accessible": db.get("PubliclyAccessible", False),
                        "storage_encrypted": db.get("StorageEncrypted", False),
                    },
                    tags=tags,
                )
            )
        return resources

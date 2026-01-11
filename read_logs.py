import boto3
from config.aws_config import AWS_ACCESS_KEY, AWS_SECRET_KEY, AWS_REGION, BUCKET_NAME

def list_logs():
    s3 = boto3.client(
        "s3",
        aws_access_key_id=AWS_ACCESS_KEY,
        aws_secret_access_key=AWS_SECRET_KEY,
        region_name=AWS_REGION
    )

    print("\n🌩 Listing CloudTrail Logs...\n")

    response = s3.list_objects_v2(Bucket=BUCKET_NAME)

    if "Contents" not in response:
        print("No logs found yet…")
        return

    for obj in response["Contents"]:
        print("→", obj["Key"])

if __name__ == "__main__":
    list_logs()

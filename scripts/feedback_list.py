"""Print landing-page feedback, oldest first. Needs AWS credentials that can read the table.
Usage: PYTHONPATH=remediation-framework/src .venv/bin/python scripts/feedback_list.py [env] (default: kiro)"""
import sys

import boto3

env = sys.argv[1] if len(sys.argv) > 1 else "kiro"
pages = boto3.client("dynamodb", region_name="us-east-1").get_paginator("query").paginate(
    TableName=f"arachne-{env}-main", KeyConditionExpression="PK = :p AND begins_with(SK, :s)",
    ExpressionAttributeValues={":p": {"S": "FEEDBACK"}, ":s": {"S": "MSG#"}})
for page in pages:
    for i in page["Items"]:
        extra = " (wants updates)" if i.get("updates", {}).get("BOOL") else ""
        print(f"{i['created_at']['S']}  [{i['kind']['S']}]  {i.get('email', {}).get('S', 'no email')}{extra}")
        print("   " + repr(i["message"]["S"])[1:-1])

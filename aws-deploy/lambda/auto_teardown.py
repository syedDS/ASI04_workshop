"""
Auto-teardown Lambda for the ASI04 workshop lab.

Triggered by an EventBridge scheduled rule (rate(N hours)) created by Terraform.
Terminates all EC2 instances tagged Workshop=<workshop_name>, then disables the
rule so it fires only once (safety-net teardown, not a permanent scheduler).

Environment variables (set by Terraform):
  WORKSHOP_TAG  — value of the Workshop tag on participant instances
  RULE_NAME     — name of the EventBridge rule to disable after first fire
"""

import os
import logging
import boto3

logger = logging.getLogger()
logger.setLevel(logging.INFO)

WORKSHOP_TAG = os.environ["WORKSHOP_TAG"]
RULE_NAME = os.environ.get("RULE_NAME", f"{WORKSHOP_TAG}-auto-teardown")


def handler(event, context):
    ec2 = boto3.client("ec2")
    events = boto3.client("events")

    # Find all instances for this workshop that are not already terminated
    response = ec2.describe_instances(
        Filters=[
            {"Name": "tag:Workshop", "Values": [WORKSHOP_TAG]},
            {"Name": "instance-state-name", "Values": ["running", "stopped", "stopping"]},
        ]
    )

    instance_ids = [
        inst["InstanceId"]
        for reservation in response.get("Reservations", [])
        for inst in reservation["Instances"]
    ]

    if not instance_ids:
        logger.info("No active instances found for workshop '%s'. Nothing to terminate.", WORKSHOP_TAG)
    else:
        logger.info(
            "Terminating %d instance(s) for workshop '%s': %s",
            len(instance_ids), WORKSHOP_TAG, instance_ids,
        )
        ec2.terminate_instances(InstanceIds=instance_ids)
        logger.info("Termination request sent.")

    # Disable the EventBridge rule so it doesn't fire again
    try:
        events.disable_rule(Name=RULE_NAME)
        logger.info("Disabled EventBridge rule '%s'.", RULE_NAME)
    except events.exceptions.ResourceNotFoundException:
        logger.warning("EventBridge rule '%s' not found — already deleted or disabled.", RULE_NAME)
    except Exception as exc:
        logger.error("Could not disable rule '%s': %s", RULE_NAME, exc)

    return {
        "workshop": WORKSHOP_TAG,
        "terminated": instance_ids,
        "rule_disabled": RULE_NAME,
    }

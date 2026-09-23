output "participant_instance_ids" {
  description = "EC2 instance IDs — one per participant"
  value = {
    for i, inst in aws_instance.participant :
    "participant-${i + 1}" => inst.id
  }
}

output "ssm_connect_commands" {
  description = "SSM port-forwarding commands. Give each participant their own set."
  value = {
    for i, inst in aws_instance.participant :
    "participant-${i + 1}" => {
      # Core services
      ctf_dashboard    = "aws ssm start-session --region ${var.aws_region} --target ${inst.id} --document-name AWS-StartPortForwardingSession --parameters '{\"portNumber\":[\"3000\"],\"localPortNumber\":[\"3000\"]}'"
      vulnerable_agent = "aws ssm start-session --region ${var.aws_region} --target ${inst.id} --document-name AWS-StartPortForwardingSession --parameters '{\"portNumber\":[\"5050\"],\"localPortNumber\":[\"5050\"]}'"
      attacker_dash    = "aws ssm start-session --region ${var.aws_region} --target ${inst.id} --document-name AWS-StartPortForwardingSession --parameters '{\"portNumber\":[\"8666\"],\"localPortNumber\":[\"8666\"]}'"
      # MCP Ecosystem Lab
      email_agent      = "aws ssm start-session --region ${var.aws_region} --target ${inst.id} --document-name AWS-StartPortForwardingSession --parameters '{\"portNumber\":[\"5080\"],\"localPortNumber\":[\"5080\"]}'"
      detection_engine = "aws ssm start-session --region ${var.aws_region} --target ${inst.id} --document-name AWS-StartPortForwardingSession --parameters '{\"portNumber\":[\"5070\"],\"localPortNumber\":[\"5070\"]}'"
      # Skill Lab
      skill_orchestrator = "aws ssm start-session --region ${var.aws_region} --target ${inst.id} --document-name AWS-StartPortForwardingSession --parameters '{\"portNumber\":[\"5090\"],\"localPortNumber\":[\"5090\"]}'"
      # Confused Deputy Lab
      deputy_agent     = "aws ssm start-session --region ${var.aws_region} --target ${inst.id} --document-name AWS-StartPortForwardingSession --parameters '{\"portNumber\":[\"5060\"],\"localPortNumber\":[\"5060\"]}'"
    }
  }
}

output "workshop_summary" {
  description = "Workshop deployment summary"
  value = {
    workshop_name       = var.workshop_name
    participant_count   = var.participant_count
    instance_type       = var.instance_type
    aws_region          = var.aws_region
    auto_teardown_hours = var.auto_teardown_hours
    estimated_cost_usd  = format("%.2f", var.participant_count * 0.167 * 8)
    note                = "Estimated cost assumes 8-hour workshop with t3.xlarge. Actual varies by region."
  }
}

output "ssm_multi_port_forward" {
  description = "Single command to forward all main ports at once (requires AWS CLI v2 + jq). Run per participant."
  value = {
    for i, inst in aws_instance.participant :
    "participant-${i + 1}" => join(" && ", [
      "aws ssm start-session --region ${var.aws_region} --target ${inst.id} --document-name AWS-StartPortForwardingSession --parameters '{\"portNumber\":[\"3000\"],\"localPortNumber\":[\"3000\"]}' &",
      "aws ssm start-session --region ${var.aws_region} --target ${inst.id} --document-name AWS-StartPortForwardingSession --parameters '{\"portNumber\":[\"5050\"],\"localPortNumber\":[\"5050\"]}' &",
      "aws ssm start-session --region ${var.aws_region} --target ${inst.id} --document-name AWS-StartPortForwardingSession --parameters '{\"portNumber\":[\"5060\"],\"localPortNumber\":[\"5060\"]}' &",
      "aws ssm start-session --region ${var.aws_region} --target ${inst.id} --document-name AWS-StartPortForwardingSession --parameters '{\"portNumber\":[\"8666\"],\"localPortNumber\":[\"8666\"]}' &",
      "wait"
    ])
  }
}

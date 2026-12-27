// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package collector

import "strings"

var hardSensitiveStateAttributes = map[string]map[string]struct{}{
	"aws_batch_job_definition": {
		"container_properties": {},
	},
	"aws_cloudwatch_event_target": {
		"input":             {},
		"input_path":        {},
		"input_transformer": {},
	},
	"aws_codebuild_project": {
		"environment": {},
	},
	"aws_ecs_task_definition": {
		"container_definitions": {},
	},
	"aws_elastic_beanstalk_environment": {
		"setting": {},
	},
	"aws_iam_policy": {
		"policy": {},
	},
	"aws_lambda_function": {
		"environment": {},
	},
	"aws_launch_configuration": {
		"user_data": {},
	},
	"aws_launch_template": {
		"user_data": {},
	},
	"aws_sfn_state_machine": {
		"definition": {},
	},
	"aws_sns_topic_subscription": {
		"endpoint": {},
	},
	"aws_ssm_parameter": {
		"value": {},
	},
	"azurerm_linux_virtual_machine": {
		"user_data": {},
	},
	"google_compute_instance": {
		"metadata":                {},
		"metadata_startup_script": {},
	},
	"helm_release": {
		"values": {},
	},
	"kubernetes_config_map": {
		"data": {},
	},
	"pagerduty_service_integration": {
		"integration_key": {},
		"routing_key":     {},
	},
	"pagerduty_user": {
		"email": {},
	},
	"pagerduty_webhook_subscription": {
		"config":         {},
		"html_url":       {},
		"private_url":    {},
		"secret":         {},
		"webhook_secret": {},
	},
	"terraform_remote_state": {
		"config":  {},
		"outputs": {},
	},
}

func isHardSensitiveStateAttribute(resourceType string, attributeKey string) bool {
	trimmedType := strings.TrimSpace(resourceType)
	trimmedKey := strings.TrimSpace(attributeKey)
	if attributes, ok := hardSensitiveStateAttributes[trimmedType]; ok {
		if _, found := attributes[trimmedKey]; found {
			return true
		}
	}
	if baseType, ok := strings.CutPrefix(trimmedType, "data."); ok {
		if attributes, ok := hardSensitiveStateAttributes[baseType]; ok {
			_, found := attributes[trimmedKey]
			return found
		}
	}
	return false
}

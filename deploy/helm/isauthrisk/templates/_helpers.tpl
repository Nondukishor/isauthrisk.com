{{/*
Expand the name of the chart.
*/}}
{{- define "isauthrisk.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" }}
{{- end }}

{{/*
Create a default fully qualified app name.
*/}}
{{- define "isauthrisk.fullname" -}}
{{- if .Values.fullnameOverride }}
{{- .Values.fullnameOverride | trunc 63 | trimSuffix "-" }}
{{- else }}
{{- $name := default .Chart.Name .Values.nameOverride }}
{{- if contains $name .Release.Name }}
{{- .Release.Name | trunc 63 | trimSuffix "-" }}
{{- else }}
{{- printf "%s-%s" .Release.Name $name | trunc 63 | trimSuffix "-" }}
{{- end }}
{{- end }}
{{- end }}

{{/*
Create chart name and version as used by the chart label.
*/}}
{{- define "isauthrisk.chart" -}}
{{- printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" | trunc 63 | trimSuffix "-" }}
{{- end }}

{{/*
Common labels.
*/}}
{{- define "isauthrisk.labels" -}}
helm.sh/chart: {{ include "isauthrisk.chart" . }}
{{ include "isauthrisk.selectorLabels" . }}
{{- if .Chart.AppVersion }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
{{- end }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end }}

{{/*
Base selector labels.
*/}}
{{- define "isauthrisk.selectorLabels" -}}
app.kubernetes.io/name: {{ include "isauthrisk.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end }}

{{/*
Component-specific selector labels.
Expects a dict: (dict "root" . "component" "api")
*/}}
{{- define "isauthrisk.componentSelectorLabels" -}}
{{ include "isauthrisk.selectorLabels" .root }}
app.kubernetes.io/component: {{ .component }}
{{- end }}

{{/*
Component-specific full labels.
Expects a dict: (dict "root" . "component" "api")
*/}}
{{- define "isauthrisk.componentLabels" -}}
{{ include "isauthrisk.labels" .root }}
app.kubernetes.io/component: {{ .component }}
{{- end }}

{{/*
Resolve the Secret name used for sensitive environment variables.
*/}}
{{- define "isauthrisk.secretName" -}}
{{- if .Values.secrets.existingSecret }}
{{- .Values.secrets.existingSecret }}
{{- else }}
{{- printf "%s-secrets" (include "isauthrisk.fullname" .) }}
{{- end }}
{{- end }}

{{/*
Resolve the ConfigMap name used for non-sensitive environment variables.
*/}}
{{- define "isauthrisk.configMapName" -}}
{{- printf "%s-config" (include "isauthrisk.fullname" .) }}
{{- end }}

{{/*
Resolve container image string.
Expects a dict: (dict "image" .Values.api.image "chart" .Chart)
*/}}
{{- define "isauthrisk.image" -}}
{{- $tag := default .chart.AppVersion .image.tag -}}
{{- printf "%s:%s" .image.repository $tag -}}
{{- end }}

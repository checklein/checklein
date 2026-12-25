{{- define "checklein.name" -}}
{{- .Chart.Name | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "checklein.fullname" -}}
{{- if contains .Chart.Name .Release.Name -}}
{{- .Release.Name | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- printf "%s-%s" .Release.Name .Chart.Name | trunc 63 | trimSuffix "-" -}}
{{- end -}}
{{- end -}}

{{- define "checklein.selectorLabels" -}}
app.kubernetes.io/name: {{ include "checklein.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end -}}

{{- define "checklein.labels" -}}
{{ include "checklein.selectorLabels" . }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" }}
{{- end -}}

{{/* Trust-list ConfigMap name, if any. */}}
{{- define "checklein.trustListConfigMap" -}}
{{- if .Values.existingTrustListConfigMap -}}
{{- .Values.existingTrustListConfigMap -}}
{{- else if .Values.trustLists -}}
{{- printf "%s-trust-lists" (include "checklein.fullname" .) -}}
{{- end -}}
{{- end -}}

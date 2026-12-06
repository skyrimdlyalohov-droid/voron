{{- define "voron.name" -}}
{{- .Chart.Name -}}
{{- end -}}

{{- define "voron.fullname" -}}
{{- if contains .Chart.Name .Release.Name -}}
{{- .Release.Name -}}
{{- else -}}
{{- printf "%s-%s" .Release.Name .Chart.Name -}}
{{- end -}}
{{- end -}}

{{- define "voron.labels" -}}
app.kubernetes.io/name: {{ include "voron.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end -}}

{{- define "voron.selectorLabels" -}}
app.kubernetes.io/name: {{ include "voron.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end -}}

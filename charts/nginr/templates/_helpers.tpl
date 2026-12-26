{{- define "nginr.fullname" -}}
{{- if contains "nginr" .Release.Name }}{{ .Release.Name | trunc 63 | trimSuffix "-" }}{{ else }}{{ printf "%s-nginr" .Release.Name | trunc 63 | trimSuffix "-" }}{{ end }}
{{- end }}
{{- define "nginr.select" -}}
app.kubernetes.io/name: nginr
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end }}
{{- define "nginr.labels" -}}
{{ include "nginr.select" . }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version }}
{{- end }}
{{- define "nginr.account" -}}
{{- if .Values.serviceAccount.create }}{{ default (include "nginr.fullname" .) .Values.serviceAccount.name }}{{ else }}{{ default "default" .Values.serviceAccount.name }}{{ end }}
{{- end }}

{{/* A list as words. YAML reads a plain `off` as false */}}
{{- define "nginr.words" -}}
{{- $w := list }}
{{- range . }}{{ if not (toString . | trim) }}{{ fail "a name in the values of nginr is empty" }}{{ end }}{{ $w = append $w (ternary "off" (toString .) (eq (toString .) "false")) }}{{ end }}
{{- join " " $w }}
{{- end }}

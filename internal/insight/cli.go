package insight

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"
)

func envOrDefault(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

// RunCLI executes `<binName> insight [flags]`, writing the report to stdout.
func RunCLI(ctx context.Context, binName string, args []string) error {
	return RunCLIWithIO(ctx, binName, args, os.Stdin, os.Stdout, os.Stderr)
}

// RunCLIWithIO executes the insight subcommand with explicit I/O streams (for testing).
func RunCLIWithIO(ctx context.Context, binName string, args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet(binName+" insight", flag.ContinueOnError)
	fs.SetOutput(stderr)

	var (
		logFile        string
		metricsURL     string
		since          time.Duration
		llmURL         string
		model          string
		llmAPIKey      string
		allowRemoteLLM bool
		lang           string
		noLLM          bool
		asJSON         bool
		timeout        time.Duration
	)

	fs.StringVar(&logFile, "log-file", "", "Path to qtunnel JSON log file (omit to read from stdin)")
	fs.StringVar(&metricsURL, "metrics-url", os.Getenv("QTUN_METRICS_URL"), "Optional Prometheus /metrics URL to include in analysis (e.g. http://127.0.0.1:9090/metrics)")
	fs.DurationVar(&since, "since", 0, "Only include log events newer than this duration (e.g. 12h, 24h; 0=all)")
	fs.StringVar(&llmURL, "llm-url", envOrDefault("QTUN_INSIGHT_LLM_URL", DefaultLLMURL), "OpenAI-compatible /v1 endpoint (vLLM, llama.cpp, SGLang, Ollama /v1; env: QTUN_INSIGHT_LLM_URL)")
	fs.StringVar(&model, "model", os.Getenv("QTUN_INSIGHT_MODEL"), "Model ID to request (auto-discovered from /v1/models if omitted; env: QTUN_INSIGHT_MODEL)")
	fs.StringVar(&llmAPIKey, "llm-api-key", os.Getenv("QTUN_INSIGHT_API_KEY"), "Optional Bearer API key for the inference server (env: QTUN_INSIGHT_API_KEY)")
	fs.BoolVar(&allowRemoteLLM, "allow-remote-llm", false, "Allow non-loopback -llm-url (e.g. a private LAN/WireGuard vLLM host)")
	fs.StringVar(&lang, "lang", "en", "Output language for LLM narrative report (e.g. en, ru)")
	fs.BoolVar(&noLLM, "no-llm", false, "Print deterministic Markdown report without calling an LLM")
	fs.BoolVar(&asJSON, "json", false, "Print deterministic aggregated JSON summary without calling an LLM")
	fs.DurationVar(&timeout, "timeout", DefaultLLMTimeout, "HTTP timeout for LLM inference")

	if err := fs.Parse(args); err != nil {
		return err
	}

	logReader := stdin
	if strings.TrimSpace(logFile) != "" {
		f, err := os.Open(logFile)
		if err != nil {
			return fmt.Errorf("open log file %q: %w", logFile, err)
		}
		defer func() { _ = f.Close() }()
		logReader = f
	}

	summary, err := ParseLogs(logReader, ParseOptions{Since: since})
	if err != nil {
		return err
	}

	if strings.TrimSpace(metricsURL) != "" {
		metricsMap, err := FetchMetrics(ctx, metricsURL)
		if err != nil {
			_, _ = fmt.Fprintf(stderr, "warning: could not fetch metrics from %s: %v\n", metricsURL, err)
		} else {
			summary.Metrics = metricsMap
		}
	}

	if asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(summary)
	}

	if noLLM {
		_, err := io.WriteString(stdout, RenderDeterministicMarkdown(summary))
		return err
	}

	report, err := GenerateReport(ctx, summary, LLMConfig{
		BaseURL:        llmURL,
		Model:          model,
		APIKey:         llmAPIKey,
		AllowRemoteLLM: allowRemoteLLM,
		Language:       lang,
		Timeout:        timeout,
	})
	if err != nil {
		return err
	}
	_, err = io.WriteString(stdout, report)
	return err
}

# AI (experimental)

> This is new. The options below may still change. [Tell us](https://github.com/svviitzerland/nginr/issues) how it works for you.

One address for all your AI models. Your apps talk to nginr, and nginr talks to Claude, GPT, Gemini or the model on your own machine. If one of them is down, the next one answers.

```nginr
ai.example.com {
	ai {
		key web sha256:0c3a1f0e5f7b9d2846a1c3e5f7092b4d6f8a0c2e4f6071829a3b4c5d6e7f8091 1M/day
		model smart anthropic/claude-opus-5-6 openai/gpt-4o
		model local ollama/qwen3
	}
}
```

1. Make a key for your app with `nginr ai-key web`. It prints the key for the app and the `key` line for the config.
2. Give nginr the keys of your providers in its environment, here `ANTHROPIC_API_KEY` and `OPENAI_API_KEY`.
3. Point your app at nginr. Only the address, the key and the name of the model change.

```sh
# whatever uses the OpenAI SDK
export OPENAI_BASE_URL=https://ai.example.com/v1
export OPENAI_API_KEY=nginr-...

# whatever uses the Anthropic SDK
export ANTHROPIC_BASE_URL=https://ai.example.com
export ANTHROPIC_API_KEY=nginr-...
```

It fits into a site you already have. `ai` takes only the paths listed [below](#what-works), the rest goes to your files or your app.

## Any app with any model

There are two languages in use, the one of OpenAI and the one of Anthropic. Everybody else speaks one of them. An app can use either with every model, nginr translates where it has to, also in streams and with tools and pictures. Where both sides speak the same, everything goes through as it is.

| Name | Speaks | Key |
|---|---|---|
| `anthropic` | Anthropic | `ANTHROPIC_API_KEY` |
| `openai` | OpenAI | `OPENAI_API_KEY` |
| `gemini` | OpenAI | `GEMINI_API_KEY` |
| `groq` | OpenAI | `GROQ_API_KEY` |
| `mistral` | OpenAI | `MISTRAL_API_KEY` |
| `deepseek` | OpenAI | `DEEPSEEK_API_KEY` |
| `xai` | OpenAI | `XAI_API_KEY` |
| `together` | OpenAI | `TOGETHER_API_KEY` |
| `openrouter` | OpenAI | `OPENROUTER_API_KEY` |
| `ollama` | both | none, it is asked at `localhost:11434` |

Anything else, such as vLLM or llama.cpp, needs only its address. With several, each request goes to the one that has the least to do.

```nginr
ai.example.com {
	ai {
		public
		provider gpu http://10.0.0.5:8000 http://10.0.0.6:8000
		model local gpu/qwen3
	}
}
```

| Option of `provider` | |
|---|---|
| `key {$NAME}` | The key, from the environment |
| `key_file <path>` | The key, from a file, such as a Docker or systemd secret |
| `format openai anthropic` | What it speaks, without it OpenAI |

`provider ollama http://10.0.0.7:11434` changes the address of a known one. The key from the table goes to the usual address only.

## Models

`model <name> <provider>/<model> ...` gives a model a name. The targets are tried in the order you write them.

- The next one is asked after no connection, no answer in time, 408, 429, any 5xx, or when the provider does not accept your key. The one that failed is left alone for 10 seconds, or as long as it says itself.
- A mistake in the request, such as a prompt that is too long, goes back to the app. No other target is asked.
- Once a stream has begun it stays where it is. If it breaks off, the app gets an error and not half an answer that looks whole.

`model claude-* anthropic/claude-*` takes every name that fits, so an app can pick. Everybody with a key can then use all of them, also the expensive ones.

## Keys and limits

```nginr
ai.example.com {
	ai {
		key web sha256:0c3a1f0e5f7b9d2846a1c3e5f7092b4d6f8a0c2e4f6071829a3b4c5d6e7f8091 {
			models local
			limit 1M/day 60r/m
		}
		model local ollama/qwen3
	}
}
```

`1M/day` are tokens, in and out together. `60r/m` are requests. A day starts at midnight UTC. What a request takes is known only when it is done, so the last one can go over the limit.

The counts survive a restart. They are saved every 10 seconds, so after a crash a few seconds are missing. Each server counts for itself (yet).

## What keeps it safe

- Without a `key` the config does not load. `public` turns that off, for a site that is protected in another way.
- The config has only a hash of each key. Somebody who reads it can not use it.
- The keys of your providers never reach an app. They are not in the logs, not in error messages and not in the admin API.
- An app can not choose where a request goes. That is only in the config, and redirects are not followed.
- Headers and cookies of the app stay at nginr, and so do those of the provider.
- What people ask and what they get is not logged. The access log shows which key asked and who answered.

If the site has a [`waf`](security.md), questions about code can look like an attack to it. Leave it off for this site, the keys protect it.

## What works

| Path | |
|---|---|
| `/v1/chat/completions` | Every model |
| `/v1/messages` | Every model |
| `/v1/messages/count_tokens` | Exact with Anthropic, a guess with others |
| `/v1/responses`, `/v1/embeddings` | Models of a provider that speaks OpenAI, if it has them |
| `/v1/models` | The models this key may use |

A translation loses a little.

- `temperature` and `top_p` do not reach a model that speaks only Anthropic, newer Claude models refuse them. Neither do `seed` and the penalties.
- The thoughts of a model are left out.
- Tools that run at the provider, such as its web search, work only without a translation. So do sound and documents.
- Without `max_tokens` an answer from Claude has at most 8192 tokens.

Prices in dollars, a cache for answers and sending a conversation to the same GPU again are not there (yet).

## Other options

| Option of `ai` | Default | |
|---|---|---|
| `timeout` | `2m`, without a stream `10m` | How long to wait for an answer to begin |
| `max_body` | `32MB` | The largest request |

[Metrics](features.md) has the requests, tokens and failures by key and model.

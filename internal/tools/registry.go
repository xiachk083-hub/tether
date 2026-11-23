// Package tools implements the seven MCP tools exposed by tether.
package tools

import (
	"errors"
	"fmt"
	"sort"

	"github.com/xiachk083-hub/tether/internal/config"
)

// ErrUnknownTool lets the MCP layer map an unknown tool name to -32602.
var ErrUnknownTool = errors.New("unknown tool")

// Definition is one MCP tool declaration.
type Definition struct {
	Name        string         `json:"name"`
	Description string         `json:"description"`
	InputSchema map[string]any `json:"inputSchema"`
}

// Registry dispatches MCP tool calls against the live workspace config.
type Registry struct {
	cfg *config.Config
}

// New creates a registry.
func New(cfg *config.Config) *Registry {
	return &Registry{cfg: cfg}
}

// Definitions returns all seven tools in stable order.
func (r *Registry) Definitions() []Definition {
	return []Definition{
		{
			Name:        "tether_list_workspaces",
			Description: "List configured tether workspaces with description, read-only flag, and whether the directory currently exists.",
			InputSchema: objectSchema(map[string]any{}, nil),
		},
		{
			Name:        "tether_read_file",
			Description: "Read a UTF-8 text file inside a configured workspace. Path traversal, symlink escapes, and sensitive files are rejected.",
			InputSchema: objectSchema(map[string]any{
				"workspace": stringSchema("Workspace name."),
				"rel_path":  stringSchema("Workspace-relative file path."),
				"max_chars": map[string]any{
					"type": "integer", "minimum": 1, "maximum": 200000, "default": 8000,
					"description": "Maximum number of characters to return.",
				},
			}, []string{"workspace", "rel_path"}),
		},
		{
			Name:        "tether_write_file",
			Description: "Atomically write a UTF-8 text file inside a configured workspace. Existing files require overwrite=true.",
			InputSchema: objectSchema(map[string]any{
				"workspace": stringSchema("Workspace name."),
				"rel_path":  stringSchema("Workspace-relative file path."),
				"content":   stringSchema("Full UTF-8 file content."),
				"overwrite": map[string]any{"type": "boolean", "default": false, "description": "Allow replacing an existing file."},
			}, []string{"workspace", "rel_path", "content"}),
		},
		{
			Name:        "tether_edit_file",
			Description: "Replace text in a workspace file atomically, with CRLF/LF compatibility. replace_all=false requires exactly one occurrence.",
			InputSchema: objectSchema(map[string]any{
				"workspace":   stringSchema("Workspace name."),
				"rel_path":    stringSchema("Workspace-relative file path."),
				"old_string":  stringSchema("Exact text to replace; must not be empty."),
				"new_string":  stringSchema("Replacement text; may be empty."),
				"replace_all": map[string]any{"type": "boolean", "default": false, "description": "Replace every occurrence."},
			}, []string{"workspace", "rel_path", "old_string", "new_string"}),
		},
		{
			Name:        "tether_glob",
			Description: "List files in a workspace using glob patterns, including ** recursion. Skips VCS/dependency/cache directories, links, and sensitive files.",
			InputSchema: objectSchema(map[string]any{
				"workspace":   stringSchema("Workspace name."),
				"pattern":     stringSchema("Workspace-relative glob (supports **)."),
				"max_results": map[string]any{"type": "integer", "minimum": 1, "maximum": 2000, "default": 200},
			}, []string{"workspace", "pattern"}),
		},
		{
			Name:        "tether_grep",
			Description: "Regex-search text files in a workspace. Skips binary, oversized (>2 MB), sensitive, and ignored files.",
			InputSchema: objectSchema(map[string]any{
				"workspace":   stringSchema("Workspace name."),
				"pattern":     stringSchema("Go/RE2 regular expression."),
				"rel_path":    map[string]any{"type": "string", "default": "", "description": "Optional file or directory scope."},
				"glob_filter": map[string]any{"type": "string", "default": "", "description": "Optional glob filter."},
				"ignore_case": map[string]any{"type": "boolean", "default": false},
				"max_matches": map[string]any{"type": "integer", "minimum": 1, "maximum": 1000, "default": 100},
			}, []string{"workspace", "pattern"}),
		},
		{
			Name:        "tether_run_cmd",
			Description: "Run one whitelisted program inside a workspace without shell interpolation, with a hard timeout and Windows process-tree cleanup.",
			InputSchema: objectSchema(map[string]any{
				"workspace":   stringSchema("Workspace name."),
				"argv":        map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "minItems": 1, "description": "Executable name followed by arguments."},
				"timeout_sec": map[string]any{"type": "integer", "minimum": 1, "maximum": 60, "default": 30},
			}, []string{"workspace", "argv"}),
		},
	}
}

// Call executes one tool. Unknown names return ErrUnknownTool; all runtime,
// parameter and security failures are returned as a structured ok=false object.
func (r *Registry) Call(name string, args map[string]any) (result map[string]any, err error) {
	if args == nil {
		args = map[string]any{}
	}
	defer func() {
		if rec := recover(); rec != nil {
			result = map[string]any{"ok": false, "error": fmt.Sprintf("internal tool panic: %v", rec)}
			err = nil
		}
	}()
	var out map[string]any
	switch name {
	case "tether_list_workspaces":
		out, err = r.listWorkspaces(args)
	case "tether_read_file":
		out, err = r.readFile(args)
	case "tether_write_file":
		out, err = r.writeFile(args)
	case "tether_edit_file":
		out, err = r.editFile(args)
	case "tether_glob":
		out, err = r.glob(args)
	case "tether_grep":
		out, err = r.grep(args)
	case "tether_run_cmd":
		out, err = r.runCmd(args)
	default:
		return nil, ErrUnknownTool
	}
	if err != nil {
		return map[string]any{"ok": false, "error": err.Error()}, nil
	}
	if out == nil {
		out = map[string]any{"ok": true}
	}
	return out, nil
}

func (r *Registry) listWorkspaces(args map[string]any) (map[string]any, error) {
	workspaces := r.cfg.Workspaces()
	names := make([]string, 0, len(workspaces))
	for name := range workspaces {
		names = append(names, name)
	}
	sort.Strings(names)
	items := make([]map[string]any, 0, len(names))
	for _, name := range names {
		ws := workspaces[name]
		exists := false
		if st, err := statDir(ws.Root); err == nil && st {
			exists = true
		}
		items = append(items, map[string]any{
			"name":        name,
			"description": ws.Description,
			"read_only":   ws.ReadOnly,
			"exists":      exists,
		})
	}
	return map[string]any{
		"ok":         true,
		"workspaces": items,
		"count":      len(items),
	}, nil
}

func objectSchema(properties map[string]any, required []string) map[string]any {
	schema := map[string]any{
		"type":                 "object",
		"properties":           properties,
		"additionalProperties": false,
	}
	if len(required) > 0 {
		schema["required"] = required
	}
	return schema
}

func stringSchema(description string) map[string]any {
	return map[string]any{"type": "string", "description": description}
}

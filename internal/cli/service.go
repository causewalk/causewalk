package cli

import (
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"text/tabwriter"

	"github.com/spf13/cobra"

	"github.com/causewalk/causewalk/internal/model"
)

func newServiceCmd(d deps) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "service",
		Short: "Manage services that are not containers (PostgreSQL, Redis, HTTP endpoints)",
		Long: "Declare services Causewalk cannot discover: PostgreSQL or Redis installed on a host,\n" +
			"and HTTP health endpoints. They belong to a saved target (or local, this machine) and\n" +
			"are checked on every scan of it. Addresses are seen from the target: over SSH,\n" +
			"127.0.0.1 is the remote host itself. Stored in the user config file; passwords only\n" +
			"as keyring://NAME (see `causewalk secret set`).",
		Args: cobra.NoArgs,
	}
	cmd.AddCommand(newServiceAddCmd(d), newServiceListCmd(d), newServiceRemoveCmd(d))
	return cmd
}

type serviceAddFlags struct {
	target, typ, address, url, expect string
	tlsSkipVerify                     bool
	user, password, database          string
}

func newServiceAddCmd(d deps) *cobra.Command {
	var f serviceAddFlags
	cmd := &cobra.Command{
		Use:   "add NAME -t TARGET --type postgres|redis|http (--address HOST:PORT | --url URL)",
		Short: "Declare a service on a target",
		Example: "  causewalk service add api-health -t prod --type http --url http://127.0.0.1:8080/actuator/health\n" +
			"  causewalk service add billing-db -t db1 --type postgres --address 127.0.0.1:5432 --user causewalk --password keyring://billing-db\n" +
			"  causewalk service add cache -t local --type redis --address 127.0.0.1:6379",
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			spec, err := f.spec(args[0])
			if err != nil {
				return usageError{err}
			}
			if f.target == "" {
				return usageError{errors.New("-t TARGET is required (a saved target, or local)")}
			}
			cfg, path, err := d.loadConfig()
			if err != nil {
				return err
			}
			err = cfg.Edit(f.target, func(t *model.Target) error {
				if slices.ContainsFunc(t.Services, func(s model.ServiceSpec) bool { return s.Name == spec.Name }) {
					return fmt.Errorf("target %s already has a service %s; remove it first with `causewalk service remove %s -t %s`", t.Name, spec.Name, spec.Name, t.Name)
				}
				t.Services = append(t.Services, spec)
				return f.addLogin(t, spec)
			})
			if err != nil {
				return usageError{err}
			}
			if err := cfg.Save(path); err != nil {
				return err
			}
			where := spec.Address + spec.URL
			fmt.Fprintf(cmd.OutOrStdout(), "Added %s service %s (%s) to target %s in %s\nCheck it with: causewalk diagnose -t %s\n",
				spec.Type, spec.Name, where, f.target, path, f.target)
			return nil
		},
	}
	fl := cmd.Flags()
	fl.StringVarP(&f.target, "target", "t", "", "saved target name, or local for this machine")
	fl.StringVar(&f.typ, "type", "", "postgres, redis or http")
	fl.StringVar(&f.address, "address", "", "HOST:PORT as seen from the target (postgres, redis)")
	fl.StringVar(&f.url, "url", "", "http:// or https:// URL to GET (http)")
	fl.StringVar(&f.expect, "expect-status", "", "comma-separated status codes that mean healthy (http; default 200-399)")
	fl.BoolVar(&f.tlsSkipVerify, "tls-skip-verify", false, "accept any TLS certificate (http; self-signed internal services)")
	fl.StringVar(&f.user, "user", "", "role or ACL user to log in as (postgres, redis)")
	fl.StringVar(&f.password, "password", "", "keyring://NAME (stored with `causewalk secret set NAME`)")
	fl.StringVar(&f.database, "database", "", "database to connect to (postgres; default postgres)")
	return cmd
}

func (f serviceAddFlags) spec(name string) (model.ServiceSpec, error) {
	s := model.ServiceSpec{Name: name, Type: f.typ, Address: f.address, URL: f.url, TLSSkipVerify: f.tlsSkipVerify}
	if f.expect != "" {
		for _, p := range strings.Split(f.expect, ",") {
			c, err := strconv.Atoi(strings.TrimSpace(p))
			if err != nil {
				return s, fmt.Errorf("--expect-status %q: want codes like 200,204", f.expect)
			}
			s.ExpectStatus = append(s.ExpectStatus, c)
		}
	}
	if s.Type == model.EndpointHTTP && (f.user != "" || f.password != "" || f.database != "") {
		return s, errors.New("--user, --password and --database are for postgres and redis services")
	}
	if s.Type == model.EndpointRedis && f.database != "" {
		return s, errors.New("--database is for postgres services")
	}
	return s, s.Validate()
}

// addLogin records --user/--password as a postgres or redis entry for the
// service, so the provider checks inside it, not only that it answers.
func (f serviceAddFlags) addLogin(t *model.Target, s model.ServiceSpec) error {
	switch s.Type {
	case model.EndpointPostgres:
		if f.user == "" {
			if f.password != "" || f.database != "" {
				return errors.New("--password and --database need --user")
			}
			return nil
		}
		t.Postgres = slices.DeleteFunc(t.Postgres, func(a model.PostgresAccess) bool { return a.Service == s.Name })
		t.Postgres = append(t.Postgres, model.PostgresAccess{Service: s.Name, User: f.user, Password: f.password, Database: f.database})
	case model.EndpointRedis:
		if f.user == "" && f.password == "" {
			return nil
		}
		t.Redis = slices.DeleteFunc(t.Redis, func(a model.RedisAccess) bool { return a.Service == s.Name })
		t.Redis = append(t.Redis, model.RedisAccess{Service: s.Name, User: f.user, Password: f.password})
	}
	return nil
}

func newServiceListCmd(d deps) *cobra.Command {
	var target string
	cmd := &cobra.Command{
		Use:   "list [-t TARGET]",
		Short: "List declared services",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cfg, path, err := d.loadConfig()
			if err != nil {
				return err
			}
			targets := append([]model.Target{cfg.LocalTarget()}, cfg.Targets...)
			w := tabwriter.NewWriter(cmd.OutOrStdout(), 0, 4, 2, ' ', 0)
			n := 0
			for _, t := range targets {
				if target != "" && t.Name != target {
					continue
				}
				for _, s := range t.Services {
					if n == 0 {
						fmt.Fprintln(w, "TARGET\tSERVICE\tTYPE\tADDRESS\tLOGIN")
					}
					n++
					fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\n", t.Name, s.Name, s.Type, s.Address+s.URL, login(t, s))
				}
			}
			if n == 0 {
				fmt.Fprintf(cmd.OutOrStdout(), "No services declared in %s. Add one with `causewalk service add`.\n", path)
				return nil
			}
			return w.Flush()
		},
	}
	cmd.Flags().StringVarP(&target, "target", "t", "", "only this target (or local)")
	return cmd
}

func login(t model.Target, s model.ServiceSpec) string {
	switch s.Type {
	case model.EndpointPostgres:
		for _, a := range t.Postgres {
			if a.Service == s.Name || a.Service == "*" {
				return a.User
			}
		}
		return "-"
	case model.EndpointRedis:
		for _, a := range t.Redis {
			if a.Service == s.Name || a.Service == "*" {
				if a.User != "" {
					return a.User
				}
				return "password"
			}
		}
		return "none"
	}
	return "-"
}

func newServiceRemoveCmd(d deps) *cobra.Command {
	var target string
	cmd := &cobra.Command{
		Use:   "remove NAME -t TARGET",
		Short: "Remove a declared service (and the login added with it)",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if target == "" {
				return usageError{errors.New("-t TARGET is required (a saved target, or local)")}
			}
			cfg, path, err := d.loadConfig()
			if err != nil {
				return err
			}
			name := args[0]
			err = cfg.Edit(target, func(t *model.Target) error {
				i := slices.IndexFunc(t.Services, func(s model.ServiceSpec) bool { return s.Name == name })
				if i < 0 {
					return fmt.Errorf("target %s has no service %s", t.Name, name)
				}
				t.Services = slices.Delete(t.Services, i, i+1)
				t.Postgres = slices.DeleteFunc(t.Postgres, func(a model.PostgresAccess) bool { return a.Service == name })
				t.Redis = slices.DeleteFunc(t.Redis, func(a model.RedisAccess) bool { return a.Service == name })
				return nil
			})
			if err != nil {
				return usageError{err}
			}
			if err := cfg.Save(path); err != nil {
				return err
			}
			fmt.Fprintf(cmd.OutOrStdout(), "Removed service %s from target %s.\n", name, target)
			return nil
		},
	}
	cmd.Flags().StringVarP(&target, "target", "t", "", "saved target name, or local")
	return cmd
}

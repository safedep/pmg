package config

import (
	"os"
	"reflect"
	"slices"
	"strings"

	"github.com/safedep/dry/log"
	"github.com/safedep/dry/toolcontract"
	"github.com/spf13/viper"
)

// LockedByGlobalLockdown names the lockdown switch of the managed config in
// a locked key of Show.
const LockedByGlobalLockdown toolcontract.LockedBy = "global_lockdown"

// Show returns the effective config: each key with its value, the layer that
// set the value, and the lock that keeps it. flagChanged reports whether the
// user set a flag of the command line.
//
// The layers apply in this order, the last one wins: the default, the config
// file (the managed config when one applies), the environment, the cloud
// policy and the flag. A flag on a key that the cloud policy sets fails, so
// the two never meet.
func Show(flagChanged func(name string) bool) toolcontract.ConfigShow {
	r := Get()
	v := r.viper
	// The config did not load, so pmg runs on DefaultConfig. The template
	// names the keys, and the runtime config gives each value.
	fromRuntime := v == nil
	if fromRuntime {
		v = viper.New()
		v.SetConfigType("yaml")
		if err := readTemplate(v); err != nil {
			log.Warnf("failed to read the default config: %v", err)
		}
	}

	keys := v.AllKeys()
	slices.Sort(keys)

	fileLayer := toolcontract.LayerFile
	if r.IsManaged() {
		fileLayer = toolcontract.LayerManaged
	}
	// A file that pmg ignores sets no value, so it is the origin of no key.
	var fileKeys map[string]any
	var locked []string
	if r.ignoredConfigErr == nil && (!r.IsManaged() || r.managedConfigErr == nil) {
		var err error
		fileKeys, err = readConfigFileKeys(r.configFilePath)
		if err != nil && !os.IsNotExist(err) {
			log.Warnf("failed to read the keys of %s: %v", r.configFilePath, err)
		}
		locked = r.ManagedFileLockedKeys(keys)
	}

	flags := map[string]string{}
	for _, f := range configFlagSpecs {
		if !flagChanged(f.name) {
			continue
		}
		for _, key := range f.keys {
			flags[key] = "--" + f.name
		}
	}

	show := toolcontract.ConfigShow{
		File:        r.ConfigFilePath(),
		Directories: r.showDirectories(),
		Keys:        make([]toolcontract.ConfigKey, 0, len(keys)),
	}
	for _, key := range keys {
		entry := toolcontract.ConfigKey{Key: key, Value: v.Get(key), Origin: toolcontract.Origin{Layer: toolcontract.LayerDefault}}
		if fromRuntime {
			entry.Value = r.effectiveValue(key, entry.Value)
		}
		cloud, fromCloud := r.cloudKey(key)
		switch {
		case flags[key] != "":
			entry.Origin = toolcontract.Origin{Layer: toolcontract.LayerFlag, Source: flags[key]}
			entry.Value = r.effectiveValue(key, entry.Value)
		case fromCloud:
			entry.Origin = toolcontract.Origin{Layer: toolcontract.LayerCloud, ContractPath: cloud.Path, Revision: cloud.Revision}
			entry.Value = r.effectiveValue(key, entry.Value)
		case !r.IsLocked() && os.Getenv(envKey(key)) != "":
			entry.Origin = toolcontract.Origin{Layer: toolcontract.LayerEnv, Source: envKey(key)}
			entry.Value = r.effectiveValue(key, entry.Value)
		case mapHasDottedKey(fileKeys, key):
			entry.Origin = toolcontract.Origin{Layer: fileLayer, Source: r.configFilePath}
		}
		if slices.Contains(locked, key) {
			entry.Locked = &toolcontract.Locked{By: LockedByGlobalLockdown, Source: r.configFilePath}
		}
		show.Keys = append(show.Keys, entry)
	}
	return show
}

// envKey is the environment variable that sets key, as viper derives it.
func envKey(key string) string {
	return "PMG_" + strings.ToUpper(strings.NewReplacer("-", "_", ".", "_").Replace(key))
}

func (r *RuntimeConfig) showDirectories() []toolcontract.Directory {
	origin := func(envKey string) string {
		if os.Getenv(envKey) != "" {
			return envKey
		}
		return "default"
	}
	dirs := []toolcontract.Directory{
		{Kind: "config", Path: r.ConfigDir(), Origin: origin(pmgConfigDirEnvKey)},
		{Kind: "state", Path: r.StateDir(), Origin: origin(pmgStateDirEnvKey)},
		{Kind: "cache", Path: r.CacheDir(), Origin: origin(pmgCacheDirEnvKey)},
		{Kind: "event_log", Path: r.EventLogDir()},
		{Kind: "managed_config", Path: SystemConfigDir()},
	}
	return slices.DeleteFunc(dirs, func(d toolcontract.Directory) bool { return d.Path == "" })
}

// effectiveValue returns the value of key in the config that pmg runs with.
// The cloud layer and the flags write that config and not viper, and viper
// gives the text of an environment variable and not its decoded value. It
// returns fallback for a key that the config has no field for.
func (r *RuntimeConfig) effectiveValue(key string, fallback any) any {
	v := reflect.ValueOf(r.Config)
	for part := range strings.SplitSeq(key, ".") {
		switch v.Kind() {
		case reflect.Struct:
			field, ok := fieldByTag(v, part)
			if !ok {
				return fallback
			}
			v = field
		case reflect.Map:
			if v.Type().Key().Kind() != reflect.String {
				return fallback
			}
			v = v.MapIndex(reflect.ValueOf(part).Convert(v.Type().Key()))
			if !v.IsValid() {
				return fallback
			}
		default:
			return fallback
		}
	}
	return v.Interface()
}

func fieldByTag(v reflect.Value, name string) (reflect.Value, bool) {
	t := v.Type()
	for i := range t.NumField() {
		f := t.Field(i)
		if f.IsExported() && strings.Split(f.Tag.Get("mapstructure"), ",")[0] == name {
			return v.Field(i), true
		}
	}
	return reflect.Value{}, false
}

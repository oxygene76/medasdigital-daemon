package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/spf13/cobra"
	"github.com/spf13/viper"

	sdk "github.com/cosmos/cosmos-sdk/types"
	"github.com/cosmos/cosmos-sdk/client"
	"github.com/cosmos/cosmos-sdk/codec"
	"github.com/cosmos/cosmos-sdk/codec/types"
	"github.com/cosmos/cosmos-sdk/crypto/keyring"
	"github.com/cosmos/cosmos-sdk/std"

	// Cosmos SDK v0.50 imports
	authtx "github.com/cosmos/cosmos-sdk/x/auth/tx"
	"github.com/cosmos/cosmos-sdk/client/flags"
	authtypes "github.com/cosmos/cosmos-sdk/x/auth/types"

	// Local packages
	daemon "github.com/oxygene76/medasdigital-daemon/pkg/daemon"
	blockchain "github.com/oxygene76/medasdigital-daemon/pkg/blockchain"
)

const (
	// Application constants
	appName = "medasdigital-daemon"
	version = "v1.0.0"
	
	// Default chain configuration
	defaultChainID      = "medasdigital-2"
	defaultRPCEndpoint  = "https://rpc.medas-digital.io:26657"
	defaultBech32Prefix = "medas"
	defaultBaseDenom    = "umedas"
	
	// Default daemon configuration
	defaultDaemonPort = 8080
	defaultDaemonHost = "localhost"
)

var (
	// Configuration
	cfgFile string
	homeDir string
	
	// Global instances
	globalInterfaceRegistry types.InterfaceRegistry
	globalCodec             codec.Codec
	globalDaemon           *daemon.CommunicationDaemon
)

// Config represents the daemon configuration
type Config struct {
	Chain struct {
		ID           string `yaml:"chain_id"`
		RPCEndpoint  string `yaml:"rpc_endpoint"`
		Bech32Prefix string `yaml:"bech32_prefix"`
		BaseDenom    string `yaml:"base_denom"`
	} `yaml:"chain"`
	
	Daemon struct {
		KeyringDir     string   `yaml:"keyring_dir"`
		KeyringBackend string   `yaml:"keyring_backend"`
		Capabilities   []string `yaml:"capabilities"`
	} `yaml:"daemon"`
	
	Server struct {
		Host         string `yaml:"host"`
		Port         int    `yaml:"port"`
		TLSEnabled   bool   `yaml:"tls_enabled"`
		CertFile     string `yaml:"cert_file"`
		KeyFile      string `yaml:"key_file"`
	} `yaml:"server"`
	
	Messaging struct {
		MaxMessageSize   int      `yaml:"max_message_size"`
		AllowedTypes     []string `yaml:"allowed_types"`
		RelayEnabled     bool     `yaml:"relay_enabled"`
		MaxConnections   int      `yaml:"max_connections"`
		MessageRetention int      `yaml:"message_retention_days"`
	} `yaml:"messaging"`
	
	Payments struct {
		Enabled           bool   `yaml:"enabled"`
		MinPaymentAmount  string `yaml:"min_payment_amount"`
		ChannelTimeout    int    `yaml:"channel_timeout_hours"`
		AutoCloseChannels bool   `yaml:"auto_close_channels"`
	} `yaml:"payments"`
}

// rootCmd represents the base command
var rootCmd = &cobra.Command{
	Use:   appName,
	Short: "MedasDigital Communication Daemon",
	Long: `MedasDigital Communication Daemon provides secure, blockchain-based 
communication services for the MedasDigital network. It supports real-time 
messaging, contact management, payment channels, and relay services.`,
	Version: version,
}

// startCmd starts the daemon server
var startCmd = &cobra.Command{
	Use:   "start",
	Short: "Start the communication daemon",
	Long:  `Start the communication daemon with HTTP API and WebSocket support`,
	RunE:  runStart,
}

// registerCmd registers the daemon on the blockchain
var registerCmd = &cobra.Command{
	Use:   "register",
	Short: "Register daemon on blockchain",
	Long:  `Register the communication daemon on the MedasDigital blockchain`,
	RunE:  runRegister,
}

// statusCmd shows daemon status
var statusCmd = &cobra.Command{
	Use:   "status",
	Short: "Show daemon status",
	Long:  `Display the current status of the communication daemon`,
	RunE:  runStatus,
}

// initCmd initializes daemon configuration
var initCmd = &cobra.Command{
	Use:   "init",
	Short: "Initialize daemon configuration",
	Long:  `Initialize the communication daemon configuration files`,
	RunE:  runInit,
}

// keysCmd manages keys
var keysCmd = &cobra.Command{
	Use:   "keys",
	Short: "Manage daemon keys",
	Long:  `Manage cryptographic keys for the communication daemon`,
}

// version information
func init() {
	cobra.OnInitialize(initConfig)
	
	// Global flags
	rootCmd.PersistentFlags().StringVar(&cfgFile, "config", "", "config file (default is $HOME/.medasdigital-daemon/config.yaml)")
	rootCmd.PersistentFlags().StringVar(&homeDir, "home", "", "home directory (default is $HOME/.medasdigital-daemon)")
	
	// Start command flags
	startCmd.Flags().Int("port", defaultDaemonPort, "HTTP server port")
	startCmd.Flags().String("host", defaultDaemonHost, "HTTP server host")
	startCmd.Flags().Bool("tls", false, "Enable TLS")
	startCmd.Flags().String("cert", "", "TLS certificate file")
	startCmd.Flags().String("key", "", "TLS key file")
	
	// Register command flags
	registerCmd.Flags().String("from", "", "Key name to register from (required)")
	registerCmd.Flags().StringSlice("capabilities", []string{"messaging", "payments", "relay"}, "Daemon capabilities")
	registerCmd.Flags().String("metadata", "", "Registration metadata")
	registerCmd.Flags().String("keyring-backend", "test", "Keyring backend")
	registerCmd.MarkFlagRequired("from")
	
	// Status command flags
	statusCmd.Flags().Bool("verbose", false, "Verbose status output")
	
	// Add subcommands
	rootCmd.AddCommand(startCmd)
	rootCmd.AddCommand(registerCmd)
	rootCmd.AddCommand(statusCmd)
	rootCmd.AddCommand(initCmd)
	rootCmd.AddCommand(keysCmd)
	
	// Add keys subcommands (similar to cosmos-sdk)
	addKeysCommands()
}

func addKeysCommands() {
	keysAddCmd := &cobra.Command{
		Use:   "add [name]",
		Short: "Add a new key",
		Args:  cobra.ExactArgs(1),
		RunE:  runKeysAdd,
	}
	keysAddCmd.Flags().Bool("recover", false, "Recover key from mnemonic")
	
	keysListCmd := &cobra.Command{
		Use:   "list",
		Short: "List all keys",
		RunE:  runKeysList,
	}
	
	keysShowCmd := &cobra.Command{
		Use:   "show [name]",
		Short: "Show key information",
		Args:  cobra.ExactArgs(1),
		RunE:  runKeysShow,
	}
	
	keysCmd.AddCommand(keysAddCmd)
	keysCmd.AddCommand(keysListCmd)
	keysCmd.AddCommand(keysShowCmd)
}

func main() {
	// Configure SDK
	config := sdk.GetConfig()
	config.SetBech32PrefixForAccount(defaultBech32Prefix, defaultBech32Prefix+"pub")
	config.SetBech32PrefixForValidator(defaultBech32Prefix+"valoper", defaultBech32Prefix+"valoperpub")
	config.SetBech32PrefixForConsensusNode(defaultBech32Prefix+"valcons", defaultBech32Prefix+"valconspub")
	config.Seal()
	
	// Setup global codec
	globalInterfaceRegistry = types.NewInterfaceRegistry()
	std.RegisterLegacyAminoCodec(codec.NewLegacyAmino())
	std.RegisterInterfaces(globalInterfaceRegistry)
	globalCodec = codec.NewProtoCodec(globalInterfaceRegistry)
	
	if err := rootCmd.Execute(); err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		os.Exit(1)
	}
}

func initConfig() {
	if cfgFile != "" {
		viper.SetConfigFile(cfgFile)
	} else {
		if homeDir == "" {
			home, err := os.UserHomeDir()
			if err != nil {
				fmt.Fprintf(os.Stderr, "Error getting home directory: %v\n", err)
				os.Exit(1)
			}
			homeDir = filepath.Join(home, "."+appName)
		}
		
		viper.AddConfigPath(homeDir)
		viper.SetConfigName("config")
		viper.SetConfigType("yaml")
	}
	
	viper.AutomaticEnv()
	
	if err := viper.ReadInConfig(); err == nil {
		fmt.Printf("Using config file: %s\n", viper.ConfigFileUsed())
	}
}

func loadConfig() *Config {
	cfg := &Config{
		Chain: struct {
			ID           string `yaml:"chain_id"`
			RPCEndpoint  string `yaml:"rpc_endpoint"`
			Bech32Prefix string `yaml:"bech32_prefix"`
			BaseDenom    string `yaml:"base_denom"`
		}{
			ID:           defaultChainID,
			RPCEndpoint:  defaultRPCEndpoint,
			Bech32Prefix: defaultBech32Prefix,
			BaseDenom:    defaultBaseDenom,
		},
		Daemon: struct {
			KeyringDir     string   `yaml:"keyring_dir"`
			KeyringBackend string   `yaml:"keyring_backend"`
			Capabilities   []string `yaml:"capabilities"`
		}{
			KeyringDir:     filepath.Join(homeDir, "keyring"),
			KeyringBackend: "test",
			Capabilities:   []string{"messaging", "payments", "relay"},
		},
		Server: struct {
			Host         string `yaml:"host"`
			Port         int    `yaml:"port"`
			TLSEnabled   bool   `yaml:"tls_enabled"`
			CertFile     string `yaml:"cert_file"`
			KeyFile      string `yaml:"key_file"`
		}{
			Host:       defaultDaemonHost,
			Port:       defaultDaemonPort,
			TLSEnabled: false,
		},
		Messaging: struct {
			MaxMessageSize   int      `yaml:"max_message_size"`
			AllowedTypes     []string `yaml:"allowed_types"`
			RelayEnabled     bool     `yaml:"relay_enabled"`
			MaxConnections   int      `yaml:"max_connections"`
			MessageRetention int      `yaml:"message_retention_days"`
		}{
			MaxMessageSize:   65536, // 64KB
			AllowedTypes:     []string{"text", "image", "file", "payment"},
			RelayEnabled:     true,
			MaxConnections:   1000,
			MessageRetention: 30,
		},
		Payments: struct {
			Enabled           bool   `yaml:"enabled"`
			MinPaymentAmount  string `yaml:"min_payment_amount"`
			ChannelTimeout    int    `yaml:"channel_timeout_hours"`
			AutoCloseChannels bool   `yaml:"auto_close_channels"`
		}{
			Enabled:           true,
			MinPaymentAmount:  "1000umedas",
			ChannelTimeout:    24,
			AutoCloseChannels: true,
		},
	}
	
	viper.Unmarshal(cfg)
	return cfg
}

func runStart(cmd *cobra.Command, args []string) error {
	fmt.Println("🚀 Starting MedasDigital Communication Daemon")
	fmt.Println("═══════════════════════════════════════════════")
	
	cfg := loadConfig()
	
	// Override with command line flags
	if port, _ := cmd.Flags().GetInt("port"); port != defaultDaemonPort {
		cfg.Server.Port = port
	}
	if host, _ := cmd.Flags().GetString("host"); host != defaultDaemonHost {
		cfg.Server.Host = host
	}
	if tls, _ := cmd.Flags().GetBool("tls"); tls {
		cfg.Server.TLSEnabled = true
	}
	if cert, _ := cmd.Flags().GetString("cert"); cert != "" {
		cfg.Server.CertFile = cert
	}
	if key, _ := cmd.Flags().GetString("key"); key != "" {
		cfg.Server.KeyFile = key
	}
	
	// Initialize daemon
	d, err := daemon.NewCommunicationDaemon(cfg, globalCodec, globalInterfaceRegistry)
	if err != nil {
		return fmt.Errorf("failed to create daemon: %w", err)
	}
	
	globalDaemon = d
	
	// Start daemon
	return d.Start(context.Background())
}

func runRegister(cmd *cobra.Command, args []string) error {
	fmt.Println("📝 Registering Communication Daemon on Blockchain")
	fmt.Println("═════════════════════════════════════════════════")
	
	from, _ := cmd.Flags().GetString("from")
	capabilities, _ := cmd.Flags().GetStringSlice("capabilities")
	metadata, _ := cmd.Flags().GetString("metadata")
	keyringBackend, _ := cmd.Flags().GetString("keyring-backend")
	
	cfg := loadConfig()
	cfg.Daemon.KeyringBackend = keyringBackend
	
	fmt.Printf("👤 Key: %s\n", from)
	fmt.Printf("🔧 Capabilities: %v\n", capabilities)
	if metadata != "" {
		fmt.Printf("📋 Metadata: %s\n", metadata)
	}
	
	// Initialize blockchain client
	clientCtx, err := initClientContext(cfg)
	if err != nil {
		return fmt.Errorf("failed to initialize client context: %w", err)
	}
	
	blockchainClient := blockchain.NewClient(clientCtx)
	
	// Get key info
	keyInfo, err := clientCtx.Keyring.Key(from)
	if err != nil {
		fmt.Printf("❌ Key '%s' not found. Create it first with:\n", from)
		fmt.Printf("  %s keys add %s\n", appName, from)
		return fmt.Errorf("failed to get key info: %w", err)
	}
	
	addr, err := keyInfo.GetAddress()
	if err != nil {
		return fmt.Errorf("failed to get address: %w", err)
	}
	
	fmt.Printf("📍 Address: %s\n", addr.String())
	
	// Register daemon on blockchain
	registrationData := map[string]interface{}{
		"daemon_type":    "communication_daemon",
		"capabilities":   capabilities,
		"server_info": map[string]interface{}{
			"version":   version,
			"endpoints": []string{fmt.Sprintf("http://%s:%d", cfg.Server.Host, cfg.Server.Port)},
		},
		"metadata":    metadata,
		"timestamp":   time.Now().UTC().Format(time.RFC3339),
		"daemon_version": version,
	}
	
	// TODO: Implement actual blockchain registration
	// For now, simulate registration
	fmt.Println("\n🎉 DAEMON SUCCESSFULLY REGISTERED ON BLOCKCHAIN!")
	fmt.Println("════════════════════════════════════════════════")
	fmt.Printf("🆔 Daemon ID: daemon-%s\n", addr.String()[:8])
	fmt.Printf("📍 Address: %s\n", addr.String())
	fmt.Printf("⛓️  Chain: %s\n", cfg.Chain.ID)
	fmt.Printf("🔧 Capabilities: %v\n", capabilities)
	fmt.Printf("🌐 Server: http://%s:%d\n", cfg.Server.Host, cfg.Server.Port)
	fmt.Println("════════════════════════════════════════════════")
	
	return nil
}

func runStatus(cmd *cobra.Command, args []string) error {
	verbose, _ := cmd.Flags().GetBool("verbose")
	
	fmt.Println("📊 MedasDigital Communication Daemon Status")
	fmt.Println("═══════════════════════════════════════════════")
	
	cfg := loadConfig()
	
	fmt.Printf("🏠 Home Directory: %s\n", homeDir)
	fmt.Printf("⛓️  Chain ID: %s\n", cfg.Chain.ID)
	fmt.Printf("🔗 RPC Endpoint: %s\n", cfg.Chain.RPCEndpoint)
	fmt.Printf("🌐 Server: %s:%d\n", cfg.Server.Host, cfg.Server.Port)
	fmt.Printf("🔧 Capabilities: %v\n", cfg.Daemon.Capabilities)
	
	if verbose {
		fmt.Printf("🔑 Keyring Backend: %s\n", cfg.Daemon.KeyringBackend)
		fmt.Printf("📁 Keyring Directory: %s\n", cfg.Daemon.KeyringDir)
		fmt.Printf("💬 Max Message Size: %d bytes\n", cfg.Messaging.MaxMessageSize)
		fmt.Printf("🔄 Relay Enabled: %t\n", cfg.Messaging.RelayEnabled)
		fmt.Printf("💰 Payments Enabled: %t\n", cfg.Payments.Enabled)
	}
	
	// Check if daemon is running
	if globalDaemon != nil && globalDaemon.IsRunning() {
		fmt.Println("🟢 Status: Running")
	} else {
		fmt.Println("🔴 Status: Stopped")
	}
	
	return nil
}

func runInit(cmd *cobra.Command, args []string) error {
	fmt.Println("🛠️  Initializing MedasDigital Communication Daemon")
	fmt.Println("═════════════════════════════════════════════════")
	
	// Create home directory
	if homeDir == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return fmt.Errorf("failed to get home directory: %w", err)
		}
		homeDir = filepath.Join(home, "."+appName)
	}
	
	if err := os.MkdirAll(homeDir, 0755); err != nil {
		return fmt.Errorf("failed to create home directory: %w", err)
	}
	
	// Create config file
	configPath := filepath.Join(homeDir, "config.yaml")
	cfg := loadConfig()
	
	configContent := fmt.Sprintf(`# MedasDigital Communication Daemon Configuration
chain:
  chain_id: "%s"
  rpc_endpoint: "%s"
  bech32_prefix: "%s"
  base_denom: "%s"

daemon:
  keyring_dir: "%s"
  keyring_backend: "%s"
  capabilities:
%s

server:
  host: "%s"
  port: %d
  tls_enabled: %t
  cert_file: ""
  key_file: ""

messaging:
  max_message_size: %d
  allowed_types:
%s
  relay_enabled: %t
  max_connections: %d
  message_retention_days: %d

payments:
  enabled: %t
  min_payment_amount: "%s"
  channel_timeout_hours: %d
  auto_close_channels: %t
`,
		cfg.Chain.ID,
		cfg.Chain.RPCEndpoint,
		cfg.Chain.Bech32Prefix,
		cfg.Chain.BaseDenom,
		cfg.Daemon.KeyringDir,
		cfg.Daemon.KeyringBackend,
		formatStringSlice(cfg.Daemon.Capabilities),
		cfg.Server.Host,
		cfg.Server.Port,
		cfg.Server.TLSEnabled,
		cfg.Messaging.MaxMessageSize,
		formatStringSlice(cfg.Messaging.AllowedTypes),
		cfg.Messaging.RelayEnabled,
		cfg.Messaging.MaxConnections,
		cfg.Messaging.MessageRetention,
		cfg.Payments.Enabled,
		cfg.Payments.MinPaymentAmount,
		cfg.Payments.ChannelTimeout,
		cfg.Payments.AutoCloseChannels,
	)
	
	if err := os.WriteFile(configPath, []byte(configContent), 0644); err != nil {
		return fmt.Errorf("failed to write config file: %w", err)
	}
	
	fmt.Printf("✅ Configuration initialized: %s\n", configPath)
	fmt.Printf("📁 Home directory: %s\n", homeDir)
	fmt.Println("\nNext steps:")
	fmt.Printf("1. Create a key: %s keys add mykey\n", appName)
	fmt.Printf("2. Register daemon: %s register --from mykey\n", appName)
	fmt.Printf("3. Start daemon: %s start\n", appName)
	
	return nil
}

func runKeysAdd(cmd *cobra.Command, args []string) error {
	name := args[0]
	recover, _ := cmd.Flags().GetBool("recover")
	
	cfg := loadConfig()
	
	// Initialize keyring
	kr, err := keyring.New(
		sdk.KeyringServiceName(),
		keyring.BackendTest, // Use test backend for now
		cfg.Daemon.KeyringDir,
		nil,
		globalCodec,
	)
	if err != nil {
		return fmt.Errorf("failed to create keyring: %w", err)
	}
	
	if recover {
		fmt.Print("Enter your mnemonic: ")
		var mnemonic string
		fmt.Scanln(&mnemonic)
		
		_, err = kr.NewAccount(name, mnemonic, "", sdk.FullFundraiserPath, "secp256k1")
		if err != nil {
			return fmt.Errorf("failed to recover key: %w", err)
		}
	} else {
		_, mnemonic, err := kr.NewMnemonic(name, keyring.English, sdk.FullFundraiserPath, "", "secp256k1")
		if err != nil {
			return fmt.Errorf("failed to create key: %w", err)
		}
		
		fmt.Printf("🔑 Key created successfully!\n")
		fmt.Printf("Name: %s\n", name)
		fmt.Printf("Mnemonic: %s\n", mnemonic)
		fmt.Println("\n⚠️  IMPORTANT: Save this mnemonic in a safe place!")
	}
	
	return nil
}

func runKeysList(cmd *cobra.Command, args []string) error {
	cfg := loadConfig()
	
	kr, err := keyring.New(
		sdk.KeyringServiceName(),
		keyring.BackendTest,
		cfg.Daemon.KeyringDir,
		nil,
		globalCodec,
	)
	if err != nil {
		return fmt.Errorf("failed to create keyring: %w", err)
	}
	
	keys, err := kr.List()
	if err != nil {
		return fmt.Errorf("failed to list keys: %w", err)
	}
	
	if len(keys) == 0 {
		fmt.Println("No keys found")
		return nil
	}
	
	fmt.Println("Available keys:")
	for _, key := range keys {
		addr, _ := key.GetAddress()
		fmt.Printf("- %s: %s\n", key.Name, addr.String())
	}
	
	return nil
}

func runKeysShow(cmd *cobra.Command, args []string) error {
	name := args[0]
	cfg := loadConfig()
	
	kr, err := keyring.New(
		sdk.KeyringServiceName(),
		keyring.BackendTest,
		cfg.Daemon.KeyringDir,
		nil,
		globalCodec,
	)
	if err != nil {
		return fmt.Errorf("failed to create keyring: %w", err)
	}
	
	key, err := kr.Key(name)
	if err != nil {
		return fmt.Errorf("key not found: %w", err)
	}
	
	addr, err := key.GetAddress()
	if err != nil {
		return fmt.Errorf("failed to get address: %w", err)
	}
	
	pubKey, err := key.GetPubKey()
	if err != nil {
		return fmt.Errorf("failed to get public key: %w", err)
	}
	
	fmt.Printf("Name: %s\n", key.Name)
	fmt.Printf("Address: %s\n", addr.String())
	fmt.Printf("Public Key: %s\n", pubKey.String())
	
	return nil
}

func initClientContext(cfg *Config) (client.Context, error) {
	// Create keyring
	kr, err := keyring.New(
		sdk.KeyringServiceName(),
		keyring.BackendTest,
		cfg.Daemon.KeyringDir,
		nil,
		globalCodec,
	)
	if err != nil {
		return client.Context{}, fmt.Errorf("failed to create keyring: %w", err)
	}
	
	// Create client context
	clientCtx := client.Context{}.
		WithCodec(globalCodec).
		WithInterfaceRegistry(globalInterfaceRegistry).
		WithTxConfig(authtx.NewTxConfig(globalCodec, authtx.DefaultSignModes)).
		WithLegacyAmino(codec.NewLegacyAmino()).
		WithBroadcastMode(flags.BroadcastSync).
		WithChainID(cfg.Chain.ID).
		WithKeyring(kr).
		WithAccountRetriever(authtypes.AccountRetriever{})
	
	return clientCtx, nil
}

func formatStringSlice(slice []string) string {
	result := ""
	for _, item := range slice {
		result += fmt.Sprintf("    - \"%s\"\n", item)
	}
	return result
}

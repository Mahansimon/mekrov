package main

// Keep existing home action IDs stable. This is separate from the benchmark
// of one installed, authenticated tunnel (menu 6).
func connectionTestMenu() error {
	title("CONNECTION TEST", "Independent two-server measurements")
	text("  Uses isolated test instances, not existing tunnels.", "dim")
	opt(1, "↗", "Run test server", "Listening side / Iran")
	opt(2, "↙", "Run test client", "Connecting side / foreign")
	opt(0, "×", "Back", "")
	choice, err := choose("Select", "0", "0", "1", "2")
	if err != nil {
		return err
	}
	switch choice {
	case "1":
		if err := runConnectionTestServer(); err != nil {
			return err
		}
		pause()
		return nil
	case "2":
		if err := runConnectionTestClient(); err != nil {
			return err
		}
		pause()
		return nil
	default:
		return nil
	}
}

`uvm_analysis_imp_decl(_cov_tx)
`uvm_analysis_imp_decl(_cov_rx)
`uvm_analysis_imp_decl(_cov_rx_stim)
`uvm_analysis_imp_decl(_cov_wire)

// -----------------------------------------------------------------------------
// USB 2.0 PHY functional coverage.
//
// No USB speed coverpoints or speed crosses are used in this file.
// The frame speed field is used only by the independent wire decoder to
// determine the physical symbol width and EOP format. It is not sampled as
// functional coverage.
//
// Coverage sources:
//   TX packet        : accepted SIE packet from sie_monitor.tx_ap
//   RX packet        : actual PHY-to-SIE packet from sie_monitor.rx_ap
//   RX stimulus      : packet offered by usb_peer.sent_ap
//   TX wire frame    : actual D+/D- samples from usb_wire_monitor.ap
//   PHY status       : sampled from virtual usb_if
//
// X/Z values are not coverage bins. A sample is skipped whenever a required
// signal is not known. The separate assertions/checkers remain responsible
// for reporting unknown signal values as verification failures.
// -----------------------------------------------------------------------------

class usb_coverage extends uvm_subscriber #(usb_packet);
  `uvm_component_utils(usb_coverage)

  uvm_analysis_imp_cov_tx     #(usb_packet,     usb_coverage) tx_imp;
  uvm_analysis_imp_cov_rx     #(usb_packet,     usb_coverage) rx_imp;
  uvm_analysis_imp_cov_rx_stim#(usb_packet,     usb_coverage) rx_stim_imp;
  uvm_analysis_imp_cov_wire   #(usb_wire_frame, usb_coverage) wire_imp;

  virtual usb_if vif;

  // ---------------------------------------------------------------------------
  // Packet-level coverage. Packet bytes include PID and CRC bytes because the
  // PHY transfers the complete byte stream presented by the SIE/peer.
  // direction: 0=TX accepted, 1=RX observed, 2=RX stimulus.
  // ---------------------------------------------------------------------------

  covergroup packet_cg with function sample(
    int direction,
    int length,
    int sof,
    int payload_pattern,
    int stuffing_kind
  );
    option.per_instance = 1;

    cp_direction: coverpoint direction {
      bins tx_accepted = {0};
      bins rx_observed = {1};
      bins rx_stimulus = {2};
    }

    cp_length: coverpoint length {
      bins one_byte = {1};
      bins short_packet = {[2:16]};
      bins medium_packet = {[17:64]};
      bins long_packet = {[65:256]};
      bins large_packet = {[257:1026]};
      bins maximum_packet = {1027};
    }

    cp_sof: coverpoint sof {
      bins normal_packet = {0};
      bins sof_packet = {1};
    }

    cp_pattern: coverpoint payload_pattern {
      bins all_zero = {0};
      bins all_one = {1};
      bins alternating = {2};
      bins mixed = {3};
    }

    cp_stuffing: coverpoint stuffing_kind {
      bins no_stuffing = {0};
      bins internal_stuffing = {1};
      bins trailing_stuffing = {2};
    }

  endgroup

  // ---------------------------------------------------------------------------
  // Byte-level coverage. One bin is created for each value from 0x00 to 0xFF.
  // Position: 0=single, 1=first, 2=middle, 3=last.
  // ---------------------------------------------------------------------------

  covergroup byte_cg with function sample(
    int direction,
    int position,
    int byte_value,
    int one_count,
    int transition_count
  );
    option.per_instance = 1;

    cp_direction: coverpoint direction {
      bins tx_accepted = {0};
      bins rx_observed = {1};
      bins rx_stimulus = {2};
    }

    cp_position: coverpoint position {
      bins single_byte = {0};
      bins first_byte = {1};
      bins middle_byte = {2};
      bins last_byte = {3};
    }

    cp_byte_value: coverpoint byte_value {
      bins all_byte_values[] = {[0:255]};
    }

    cp_one_count: coverpoint one_count {
      bins zero_ones = {0};
      bins one_or_two = {[1:2]};
      bins three_to_five = {[3:5]};
      bins six_or_seven = {[6:7]};
      bins eight_ones = {8};
    }

    cp_transitions: coverpoint transition_count {
      bins no_transition = {0};
      bins one_or_two = {[1:2]};
      bins three_or_four = {[3:4]};
      bins five_to_seven = {[5:7]};
    }

  endgroup

  // ---------------------------------------------------------------------------
  // SIE-to-PHY TX beat coverage. Samples are taken only on sie_clk_en edges.
  // handshake: 0=idle, 1=accepted, 2=stalled.
  // marker: 0=no valid beat, 1=valid/no marker, 2=SOP, 3=EOP, 4=SOP+EOP.
  // byte_class: 0=00, 1=FF, 2=55, 3=AA, 4=C3, 5=other, 6=idle.
  // ---------------------------------------------------------------------------

  covergroup tx_beat_cg with function sample(
    int handshake,
    int marker,
    int byte_class,
    int sof
  );
    option.per_instance = 1;

    cp_handshake: coverpoint handshake {
      bins idle = {0};
      bins accepted = {1};
      bins backpressured = {2};
    }

    cp_marker: coverpoint marker {
      bins no_valid = {0};
      bins valid_without_marker = {1};
      bins sop = {2};
      bins eop = {3};
      bins single_beat_packet = {4};
    }

    cp_byte: coverpoint byte_class {
      bins zero = {0};
      bins all_ones = {1};
      bins five_five = {2};
      bins aa = {3};
      bins data0_pid = {4};
      bins other = {5};
      bins idle = {6};
    }

    cp_sof: coverpoint sof {
      bins normal = {0};
      bins sof = {1};
    }
  endgroup

  // A stalled beat is sampled once when the transfer completes, VALID drops,
  // or reset interrupts the transfer. Length is counted in enabled SIE edges.
  covergroup tx_stall_cg with function sample(
    int stall_length,
    int end_reason,
    int byte_class,
    int marker
  );
    option.per_instance = 1;

    cp_stall_length: coverpoint stall_length {
      bins one_cycle = {1};
      bins short_stall = {[2:4]};
      bins medium_stall = {[5:16]};
      bins long_stall = {[17:64]};
      bins very_long_stall = {[65:$]};
    }

    cp_end_reason: coverpoint end_reason {
      bins handshake_accepted = {0};
      bins valid_removed = {1};
      bins reset_interrupted = {2};
    }

    cp_byte: coverpoint byte_class {
      bins zero = {0};
      bins all_ones = {1};
      bins five_five = {2};
      bins aa = {3};
      bins data0_pid = {4};
      bins other = {5};
    }

    cp_marker: coverpoint marker {
      bins no_marker = {0};
      bins sop = {1};
      bins eop = {2};
      bins sop_and_eop = {3};
    }
  endgroup

  // ---------------------------------------------------------------------------
  // Actual TX activity and line state.
  // Line encoding uses raw {D+,D-}: 00=SE0, 01=D-/only, 10=D+/only, 11=SE1.
  // ---------------------------------------------------------------------------

  covergroup tx_state_cg with function sample(
    int tx_active,
    int underrun,
    int line_code
  );
    option.per_instance = 1;

    cp_tx_active: coverpoint tx_active {
      bins idle = {0};
      bins active = {1};
    }

    cp_underrun: coverpoint underrun {
      bins no_underrun = {0};
      bins underrun = {1};
    }

    cp_line: coverpoint line_code {
      bins se0 = {0};
      bins dm_only = {1};
      bins dp_only = {2};
      bins se1 = {3};
    }
  endgroup

  // ---------------------------------------------------------------------------
  // Independent TX wire-frame coverage. The frame's speed field is used only
  // to reconstruct symbol boundaries and the expected EOP format. No speed
  // value is a coverpoint or a cross dimension.
  // eop_kind: 0=bad/missing, 1=SE0,SE0,J, 2=short line tail, 3=long line tail.
  // ---------------------------------------------------------------------------

  covergroup tx_wire_cg with function sample(
    int symbol_count,
    int transition_count,
    int se0_count,
    int se1_count,
    int eop_kind,
    int symbol_alignment,
    int decode_ok,
    int decoded_bytes
  );
    option.per_instance = 1;

    cp_symbol_count: coverpoint symbol_count {
      bins very_short = {[0:16]};
      bins short_frame = {[17:64]};
      bins medium_frame = {[65:512]};
      bins long_frame = {[513:4096]};
      bins very_long = {[4097:$]};
    }

    cp_transitions: coverpoint transition_count {
      bins none = {0};
      bins one_to_eight = {[1:8]};
      bins nine_to_64 = {[9:64]};
      bins sixty_five_plus = {[65:$]};
    }

    cp_se0: coverpoint se0_count {
      bins none = {0};
      bins one = {1};
      bins two = {2};
      bins three_or_more = {[3:$]};
    }

    cp_se1: coverpoint se1_count {
      bins none = {0};
      bins observed = {[1:$]};
    }

    cp_eop: coverpoint eop_kind {
      bins malformed_or_missing = {0};
      bins se0_se0_j = {1};
      bins short_line_tail = {2};
      bins long_line_tail = {3};
    }

    cp_symbol_alignment: coverpoint symbol_alignment {
      bins aligned = {1};
      bins misaligned = {0};
    }

    cp_decode: coverpoint decode_ok {
      bins decode_failed = {0};
      bins decode_passed = {1};
    }

    cp_decoded_bytes: coverpoint decoded_bytes {
      bins none = {0};
      bins one_to_four = {[1:4]};
      bins five_to_16 = {[5:16]};
      bins seventeen_to_64 = {[17:64]};
      bins above_64 = {[65:$]};
    }
  endgroup

  // ---------------------------------------------------------------------------
  // PHY-to-SIE RX status coverage. Error type is classified from real status
  // outputs; no X/Z values are sampled.
  // ---------------------------------------------------------------------------

  covergroup rx_status_cg with function sample(
    int active,
    int valid,
    int marker,
    int rx_error,
    int error_kind,
    int bus_reset,
    int line_code
  );
    option.per_instance = 1;

    cp_active: coverpoint active {
      bins inactive = {0};
      bins active = {1};
    }

    cp_valid: coverpoint valid {
      bins invalid = {0};
      bins valid = {1};
    }

    cp_marker: coverpoint marker {
      bins no_marker = {0};
      bins sop = {1};
      bins eop = {2};
      bins sop_and_eop = {3};
    }

    cp_rx_error: coverpoint rx_error {
      bins clear = {0};
      bins asserted = {1};
    }

    cp_error_kind: coverpoint error_kind {
      bins no_error = {0};
      bins stuffing_error = {1};
      bins alignment_error = {2};
      bins line_error = {3};
      bins sync_error = {4};
      bins overflow = {5};
      bins multiple_errors = {6};
    }

    cp_bus_reset: coverpoint bus_reset {
      bins no_reset = {0};
      bins reset_detected = {1};
    }

    cp_line: coverpoint line_code {
      bins se0 = {0};
      bins dm_only = {1};
      bins dp_only = {2};
      bins se1 = {3};
    }
  endgroup

  // RX drain and recovery control. These are internal observation taps already
  // connected by top_tb.sv; they are not driven by the coverage component.
  covergroup rx_drain_cg with function sample(
    int drain,
    int sync_search,
    int line_j,
    int rx_active,
    int rx_valid,
    int rx_eop
  );
    option.per_instance = 1;

    cp_drain: coverpoint drain {
      bins drain_inactive = {0};
      bins drain_active = {1};
    }

    cp_sync_search: coverpoint sync_search {
      bins disabled = {0};
      bins enabled = {1};
    }

    cp_line_j: coverpoint line_j {
      bins not_j = {0};
      bins j_detected = {1};
    }

    cp_rx_active: coverpoint rx_active {
      bins inactive = {0};
      bins active = {1};
    }

    cp_rx_valid: coverpoint rx_valid {
      bins no_byte = {0};
      bins byte_valid = {1};
    }

    cp_rx_eop: coverpoint rx_eop {
      bins not_eop = {0};
      bins eop = {1};
    }

  endgroup

  // ---------------------------------------------------------------------------
  // Digital bus line-state coverage for DUT TX pins, peer RX input pins and
  // recovered CDR output. Samples only known two-bit line values.
  // ---------------------------------------------------------------------------

  covergroup line_state_cg with function sample(int source, int line_code);
    option.per_instance = 1;

    cp_source: coverpoint source {
      bins tx_output = {0};
      bins rx_input = {1};
      bins cdr_output = {2};
    }

    cp_line: coverpoint line_code {
      bins se0 = {0};
      bins dm_only = {1};
      bins dp_only = {2};
      bins se1 = {3};
    }
  endgroup

  // Duration between line-state changes. This captures EOP/SE0, chirp K,
  // resume K, packet line runs and idle intervals without speed coverpoints.
  covergroup line_duration_cg with function sample(
    int source, int line_code, int duration_clocks
  );
    option.per_instance = 1;

    cp_source: coverpoint source {
      bins tx_output = {0};
      bins rx_input = {1};
      bins cdr_output = {2};
    }

    cp_line: coverpoint line_code {
      bins se0 = {0};
      bins dm_only = {1};
      bins dp_only = {2};
      bins se1 = {3};
    }

    cp_duration: coverpoint duration_clocks {
      bins one_clock = {1};
      bins short_run = {[2:8]};
      bins medium_run = {[9:40]};
      bins long_run = {[41:320]};
      bins reset_or_long_idle = {[321:2500]};
      bins long_control_interval = {[2501:10000]};
      bins extended_idle = {[10001:$]};
    }
  endgroup

  // ---------------------------------------------------------------------------
  // CDR activity and synchronizer pipeline coverage. Path values are internal
  // functional states: 0=none, 1=FS/LS path, 2=HS path, 3=both paths.
  // Strobe source: 0=none, 1=FS/LS, 2=HS, 3=both.
  // ---------------------------------------------------------------------------

  covergroup cdr_cg with function sample(
    int path,
    int strobe_source,
    int edge_detect,
    int recovered_strobe,
    int input_line,
    int output_line,
    int hs_meta,
    int hs_ff,
    int hs_output,
    int fsls_output
  );
    option.per_instance = 1;

    cp_path: coverpoint path {
      bins no_path = {0};
      bins fsls_path = {1};
      bins hs_path = {2};
      bins both_paths = {3};
    }

    cp_strobe_source: coverpoint strobe_source {
      bins no_strobe = {0};
      bins fsls_strobe = {1};
      bins hs_strobe = {2};
      bins both_strobes = {3};
    }

    cp_edge_detect: coverpoint edge_detect {
      bins no_edge = {0};
      bins edge_detected = {1};
    }

    cp_recovered_strobe: coverpoint recovered_strobe {
      bins low = {0};
      bins high = {1};
    }

    cp_input_line: coverpoint input_line {
      bins se0 = {0};
      bins dm_only = {1};
      bins dp_only = {2};
      bins se1 = {3};
    }

    cp_output_line: coverpoint output_line {
      bins se0 = {0};
      bins dm_only = {1};
      bins dp_only = {2};
      bins se1 = {3};
    }

    cp_hs_meta: coverpoint hs_meta {
      bins se0 = {0};
      bins dm_only = {1};
      bins dp_only = {2};
      bins se1 = {3};
    }

    cp_hs_ff: coverpoint hs_ff {
      bins se0 = {0};
      bins dm_only = {1};
      bins dp_only = {2};
      bins se1 = {3};
    }

    cp_hs_output: coverpoint hs_output {
      bins se0 = {0};
      bins dm_only = {1};
      bins dp_only = {2};
      bins se1 = {3};
    }

    cp_fsls_output: coverpoint fsls_output {
      bins se0 = {0};
      bins dm_only = {1};
      bins dp_only = {2};
      bins se1 = {3};
    }
  endgroup

  covergroup cdr_period_cg with function sample(int period);
    option.per_instance = 1;
    cp_period: coverpoint period {
      bins one_cycle = {1};
      bins short_period = {[2:8]};
      bins medium_period = {[9:40]};
      bins long_period = {[41:320]};
      bins very_long_period = {[321:$]};
    }
  endgroup

  covergroup cdr_latency_cg with function sample(int latency);
    option.per_instance = 1;
    cp_latency: coverpoint latency {
      bins zero_latency = {0};
      bins short_latency = {[1:20]};
      bins medium_latency = {[21:160]};
      bins long_latency = {[161:640]};
      bins very_long_latency = {[641:$]};
    }
  endgroup

  covergroup cdr_strobe_result_cg with function sample(int result);
    option.per_instance = 1;
    cp_result: coverpoint result {
      bins strobe_seen = {0};
      bins strobe_timeout = {1};
    }
  endgroup

  // ---------------------------------------------------------------------------
  // Device/port/power/test-mode control coverage. No speed field is sampled.
  // Selector bins: 0=normal, 1=J, 2=K, 3=SE0_NAK, 4=Test_Packet, 5=reserved.
  // ---------------------------------------------------------------------------

  covergroup device_control_cg with function sample(
    int connect_enable,
    int pullup_enable,
    int hs_termination,
    int chirp_k,
    int resume_k,
    int suspended,
    int bus_idle,
    int wakeup_request,
    int hs_signal_present,
    int test_mode_active,
    int test_selector
  );
    option.per_instance = 1;

    cp_connect: coverpoint connect_enable {
      bins disconnected = {0};
      bins connected = {1};
    }

    cp_pullup: coverpoint pullup_enable {
      bins disabled = {0};
      bins enabled = {1};
    }

    cp_hs_term: coverpoint hs_termination {
      bins disabled = {0};
      bins enabled = {1};
    }

    cp_chirp_k: coverpoint chirp_k {
      bins inactive = {0};
      bins active = {1};
    }

    cp_resume_k: coverpoint resume_k {
      bins inactive = {0};
      bins active = {1};
    }

    cp_suspended: coverpoint suspended {
      bins not_suspended = {0};
      bins suspended = {1};
    }

    cp_bus_idle: coverpoint bus_idle {
      bins active_bus = {0};
      bins idle_bus = {1};
    }

    cp_wakeup: coverpoint wakeup_request {
      bins no_request = {0};
      bins request = {1};
    }

    cp_hs_signal: coverpoint hs_signal_present {
      bins no_hs_signal = {0};
      bins hs_signal_present = {1};
    }

    cp_test_mode: coverpoint test_mode_active {
      bins normal_mode = {0};
      bins test_mode = {1};
    }

    cp_test_selector: coverpoint test_selector {
      bins normal = {0};
      bins test_j = {1};
      bins test_k = {2};
      bins test_se0_nak = {3};
      bins test_packet = {4};
      bins force_enable_not_for_device = {5};
      bins reserved = {[6:255]};
    }

  endgroup

  // Elastic-buffer occupancy coverage. The default project depth is 16; the
  // last bin also catches larger configurations without creating X/Z bins.
  covergroup eb_level_cg with function sample(int level);
    option.per_instance = 1;
    cp_level: coverpoint level {
      bins empty = {0};
      bins one_entry = {1};
      bins two_to_three = {[2:3]};
      bins four_to_seven = {[4:7]};
      bins eight_to_fifteen = {[8:15]};
      bins sixteen_or_more = {[16:$]};
    }
  endgroup

  covergroup reset_cg with function sample(int reset_event);
    option.per_instance = 1;
    cp_reset_event: coverpoint reset_event {
      bins reset_asserted = {0};
      bins reset_released = {1};
    }
  endgroup

  // ---------------------------------------------------------------------------
  // Runtime sampling state.
  // ---------------------------------------------------------------------------

  bit stall_active;
  int stall_count;
  int stall_byte_class;
  int stall_marker_class;

  int previous_tx_state;
  int previous_rx_state;
  int previous_drain_state;
  int previous_control_state;
  int previous_cdr_state;
  int previous_tx_line;
  int previous_rx_line;
  int previous_cdr_line;
  int previous_eb_level;

  bit reset_state_seen;
  bit previous_strobe;
  bit previous_edge_detect;
  bit have_previous_strobe;
  longint unsigned previous_strobe_cycle;
  longint unsigned previous_tx_line_cycle;
  longint unsigned previous_rx_line_cycle;
  longint unsigned previous_cdr_line_cycle;
  bit edge_pending;
  longint unsigned edge_cycle;

  // ---------------------------------------------------------------------------
  // Constructor and build phase.
  // ---------------------------------------------------------------------------

  function new(string name, uvm_component parent);
    super.new(name, parent);

    tx_imp       = new("tx_imp", this);
    rx_imp       = new("rx_imp", this);
    rx_stim_imp  = new("rx_stim_imp", this);
    wire_imp     = new("wire_imp", this);

    packet_cg          = new();
    byte_cg            = new();
    tx_beat_cg         = new();
    tx_stall_cg        = new();
    tx_state_cg        = new();
    tx_wire_cg         = new();
    rx_status_cg       = new();
    rx_drain_cg        = new();
    line_state_cg      = new();
    line_duration_cg   = new();
    cdr_cg             = new();
    cdr_period_cg      = new();
    cdr_latency_cg     = new();
    cdr_strobe_result_cg = new();
    device_control_cg  = new();
    eb_level_cg        = new();
    reset_cg           = new();

    stall_active = 0;
    stall_count = 0;
    stall_byte_class = 0;
    stall_marker_class = 0;

    previous_tx_state = -1;
    previous_rx_state = -1;
    previous_drain_state = -1;
    previous_control_state = -1;
    previous_cdr_state = -1;
    previous_tx_line = -1;
    previous_rx_line = -1;
    previous_cdr_line = -1;
    previous_eb_level = -1;

    reset_state_seen = 0;
    previous_strobe = 0;
    previous_edge_detect = 0;
    have_previous_strobe = 0;
    previous_strobe_cycle = 0;
    previous_tx_line_cycle = 0;
    previous_rx_line_cycle = 0;
    previous_cdr_line_cycle = 0;
    edge_pending = 0;
    edge_cycle = 0;
  endfunction

  function void build_phase(uvm_phase phase);
    super.build_phase(phase);
    if (!uvm_config_db#(virtual usb_if)::get(this, "", "vif", vif))
      `uvm_fatal("NOVIF", "usb_coverage has no virtual usb_if")
  endfunction

  // ---------------------------------------------------------------------------
  // Classification helpers. All helpers return known integer categories.
  // ---------------------------------------------------------------------------

  function int classify_pattern(usb_packet p);
    bit all_zero;
    bit all_ones;
    bit all_alternating;

    if (p == null || p.data.size() == 0)
      return -1;

    all_zero = 1;
    all_ones = 1;
    all_alternating = 1;

    foreach (p.data[i]) begin
      if (p.data[i] != 8'h00) all_zero = 0;
      if (p.data[i] != 8'hFF) all_ones = 0;
      if ((p.data[i] != 8'h55) && (p.data[i] != 8'hAA))
        all_alternating = 0;
    end

    if (all_zero) return 0;
    if (all_ones) return 1;
    if (all_alternating) return 2;
    return 3;
  endfunction

  // Starts with one because the final SYNC bit is one. USB transmits each
  // byte least-significant bit first. A trailing stuffed zero takes priority.
  function int classify_stuffing(usb_packet p);
    int ones;
    bit internal_found;
    bit trailing_found;

    ones = 1;
    internal_found = 0;
    trailing_found = 0;

    if (p == null)
      return 0;

    foreach (p.data[i]) begin
      for (int b = 0; b < 8; b++) begin
        if (p.data[i][b] === 1'b1) begin
          ones++;
          if (ones == 6) begin
            if ((i == p.data.size()-1) && (b == 7))
              trailing_found = 1;
            else
              internal_found = 1;
            ones = 0;
          end
        end else begin
          ones = 0;
        end
      end
    end

    if (trailing_found) return 2;
    if (internal_found) return 1;
    return 0;
  endfunction

  function int classify_byte(logic [7:0] value);
    case (value)
      8'h00: return 0;
      8'hFF: return 1;
      8'h55: return 2;
      8'hAA: return 3;
      8'hC3: return 4;
      default: return 5;
    endcase
  endfunction

  function int byte_population(logic [7:0] value);
    int count;
    count = 0;
    for (int i = 0; i < 8; i++)
      if (value[i] === 1'b1) count++;
    return count;
  endfunction

  function int byte_transition_count(logic [7:0] value);
    int count;
    count = 0;
    for (int i = 1; i < 8; i++)
      if (value[i] != value[i-1]) count++;
    return count;
  endfunction

  function int byte_position(int index, int length);
    if (length <= 1) return 0;
    if (index == 0) return 1;
    if (index == length-1) return 3;
    return 2;
  endfunction

  function int raw_line_code(logic [1:0] line_value);
    case (line_value)
      2'b00: return 0;
      2'b01: return 1;
      2'b10: return 2;
      2'b11: return 3;
      default: return -1;
    endcase
  endfunction

  function int marker_code(bit valid, bit sop, bit eop);
    if (!valid) return 0;
    if (sop && eop) return 4;
    if (sop) return 2;
    if (eop) return 3;
    return 1;
  endfunction

  function int byte_marker_code(bit sop, bit eop);
    if (sop && eop) return 3;
    if (sop) return 1;
    if (eop) return 2;
    return 0;
  endfunction

  function int classify_rx_error_kind(
    logic stuff_error,
    logic align_error,
    logic line_error,
    logic sync_error,
    logic overflow
  );
    int mask;
    int count;

    mask = 0;
    count = 0;
    if (stuff_error) begin mask |= 1; count++; end
    if (align_error) begin mask |= 2; count++; end
    if (line_error) begin mask |= 4; count++; end
    if (sync_error) begin mask |= 8; count++; end
    if (overflow) begin mask |= 16; count++; end

    if (count == 0) return 0;
    if (count > 1) return 6;
    case (mask)
      1: return 1;
      2: return 2;
      4: return 3;
      8: return 4;
      16: return 5;
      default: return 6;
    endcase
  endfunction

  function int classify_cdr_path(logic hs_enable, logic fsls_enable);
    case ({hs_enable, fsls_enable})
      2'b00: return 0;
      2'b01: return 1;
      2'b10: return 2;
      2'b11: return 3;
      default: return -1;
    endcase
  endfunction

  function int classify_cdr_strobe_source(logic hs_strobe, logic fsls_strobe);
    case ({hs_strobe, fsls_strobe})
      2'b00: return 0;
      2'b01: return 1;
      2'b10: return 2;
      2'b11: return 3;
      default: return -1;
    endcase
  endfunction

  function int selector_class(logic [7:0] selector);
    case (selector)
      8'h00: return 0;
      8'h01: return 1;
      8'h02: return 2;
      8'h03: return 3;
      8'h04: return 4;
      default: return 5;
    endcase
  endfunction

  // ---------------------------------------------------------------------------
  // Packet sampling entry points.
  // ---------------------------------------------------------------------------

  function void sample_packet(usb_packet p, int direction);
    int length;

    if (p == null) begin
      `uvm_warning("COV_NULL_PACKET", "Null packet ignored by functional coverage")
      return;
    end

    length = p.data.size();
    if (length == 0) begin
      `uvm_warning("COV_EMPTY_PACKET", "Zero-byte transaction ignored by packet coverage")
      return;
    end

    packet_cg.sample(
      direction,
      length,
      int'(p.sof),
      classify_pattern(p),
      classify_stuffing(p)
    );

    foreach (p.data[i]) begin
      byte_cg.sample(
        direction,
        byte_position(i, length),
        int'(p.data[i]),
        byte_population(p.data[i]),
        byte_transition_count(p.data[i])
      );
    end
  endfunction

  function void write_cov_tx(usb_packet p);
    sample_packet(p, 0);
  endfunction

  function void write_cov_rx(usb_packet p);
    sample_packet(p, 1);
  endfunction

  function void write_cov_rx_stim(usb_packet p);
    sample_packet(p, 2);
  endfunction

  // ---------------------------------------------------------------------------
  // Independent TX wire-frame coverage.
  // ---------------------------------------------------------------------------

  function void write_cov_wire(usb_wire_frame f);
    logic [1:0] symbols[$];
    logic [1:0] current_symbol;
    logic [1:0] previous_symbol;
    logic [1:0] j_line;
    byte unsigned decoded_bytes[$];
    string decode_result;
    int clocks_per_bit;
    int symbol_count;
    int transitions;
    int se0_count;
    int se1_count;
    int eop_kind;
    int tail_run;
    int aligned;
    int decode_ok;
    bit all_samples_known;
    bit sof_inferred;

    if (f == null || f.samples.size() == 0)
      return;

    // Needed only to collapse PHY-clock samples into USB symbols. It is not
    // passed to any covergroup and therefore does not create speed coverage.
    clocks_per_bit = usb_model::clocks_per_bit(f.speed);
    if (clocks_per_bit <= 0)
      return;

    all_samples_known = 1;
    foreach (f.samples[i]) begin
      if ($isunknown(f.samples[i]))
        all_samples_known = 0;
    end

    // No X/Z bin is created. The frame is skipped; assertions/checkers report
    // unknown TX pins independently.
    if (!all_samples_known)
      return;

    symbols.delete();
    aligned = ((f.samples.size() % clocks_per_bit) == 0);

    for (int i = 0; (i + clocks_per_bit) <= f.samples.size(); i += clocks_per_bit) begin
      current_symbol = f.samples[i];
      symbols.push_back(current_symbol);
      for (int c = 1; c < clocks_per_bit; c++) begin
        if (f.samples[i+c] !== current_symbol)
          aligned = 0;
      end
    end

    symbol_count = symbols.size();
    if (symbol_count == 0) begin
      decode_result = usb_wire_decoder::decode(f, 1'b0, decoded_bytes);
      tx_wire_cg.sample(0, 0, 0, 0, 0, 0, 0, 0);
      return;
    end
    transitions = 0;
    se0_count = 0;
    se1_count = 0;
    eop_kind = 0;
    previous_symbol = symbols[0];

    foreach (symbols[i]) begin
      current_symbol = symbols[i];
      if (current_symbol == 2'b00) se0_count++;
      if (current_symbol == 2'b11) se1_count++;
      if (i > 0 && current_symbol != previous_symbol)
        transitions++;
      previous_symbol = current_symbol;
    end

    if ((f.speed == LS) || (f.speed == FS)) begin
      j_line = usb_model::symbol(f.speed, 1'b1);
      if ((symbol_count >= 3) &&
          (symbols[symbol_count-3] == 2'b00) &&
          (symbols[symbol_count-2] == 2'b00) &&
          (symbols[symbol_count-1] == j_line))
        eop_kind = 1;
    end else if (f.speed == HS) begin
      current_symbol = symbols[symbol_count-1];
      tail_run = 0;
      for (int i = symbol_count-1; i >= 0; i--) begin
        if (symbols[i] == current_symbol)
          tail_run++;
        else
          break;
      end
      if (tail_run == 8)
        eop_kind = 2;
      else if (tail_run == 40)
        eop_kind = 3;
    end

    sof_inferred = ((f.speed == HS) && (eop_kind == 3));
    decode_result = usb_wire_decoder::decode(f, sof_inferred, decoded_bytes);
    decode_ok = (decode_result == "") ? 1 : 0;

    tx_wire_cg.sample(
      symbol_count,
      transitions,
      se0_count,
      se1_count,
      eop_kind,
      aligned,
      decode_ok,
      decoded_bytes.size()
    );
  endfunction

  // ---------------------------------------------------------------------------
  // TX beat sampling: sample only real enabled SIE clock edges.
  // ---------------------------------------------------------------------------

  task sample_tx_interface();
    int handshake;
    int marker;
    int byte_class;
    int sof_value;
    int end_reason;

    forever begin
      @(posedge vif.clk);

      if (vif.rst_n === 1'b0) begin
        if (stall_active && stall_count > 0) begin
          tx_stall_cg.sample(
            stall_count, 2, stall_byte_class, stall_marker_class
          );
        end
        stall_active = 0;
        stall_count = 0;
      end else if ((vif.rst_n === 1'b1) &&
                   (vif.diag_mode === 1'b0) &&
                   (vif.sie_clk_en === 1'b1)) begin
        if (!$isunknown({vif.sie_valid, vif.sie_ready,
                         vif.sie_sop, vif.sie_eop})) begin

          if (vif.sie_valid === 1'b0) begin
            handshake = 0;
            marker = 0;
            byte_class = 6;
            sof_value = 0;
          end else if (!$isunknown({vif.sie_data, vif.sof})) begin
            if (vif.sie_ready === 1'b1)
              handshake = 1;
            else
              handshake = 2;
            marker = marker_code(1'b1, vif.sie_sop, vif.sie_eop);
            byte_class = classify_byte(vif.sie_data);
            sof_value = int'(vif.sof);
          end else begin
            handshake = -1;
          end

          if (handshake >= 0) begin
            tx_beat_cg.sample(handshake, marker, byte_class, sof_value);

            if ((vif.sie_valid === 1'b1) &&
                (vif.sie_ready === 1'b0)) begin
              if (!stall_active) begin
                stall_active = 1;
                stall_count = 0;
                stall_byte_class = byte_class;
                stall_marker_class = byte_marker_code(vif.sie_sop, vif.sie_eop);
              end
              stall_count++;
            end else if (stall_active) begin
              end_reason = (vif.sie_valid === 1'b1) ? 0 : 1;
              tx_stall_cg.sample(
                stall_count, end_reason, stall_byte_class, stall_marker_class
              );
              stall_active = 0;
              stall_count = 0;
            end
          end
        end
      end
    end
  endtask

  // ---------------------------------------------------------------------------
  // Interface/control/status sampling. Sample at negedge + 1 ps so registered
  // DUT outputs from the preceding active edge have settled.
  // ---------------------------------------------------------------------------

  task sample_phy_interface();
    int tx_line;
    int rx_line;
    int cdr_line;
    int current_tx_state;
    int current_rx_state;
    int current_drain_state;
    int current_control_state;
    int current_cdr_state;
    int current_eb;
    int marker;
    int error_kind;
    int path;
    int strobe_source;
    int period;
    int latency;
    int selector_value;
    int line_duration;

    forever begin
      @(negedge vif.clk);
      #1ps;

      // Reset assertion/release coverage. Only the reset event itself is
      // sampled; no X/Z data values are turned into coverage bins.
      if (vif.rst_n === 1'b0) begin
        if (!reset_state_seen) begin
          reset_cg.sample(0);
          reset_state_seen = 1;
        end
        stall_active = 0;
        stall_count = 0;
        previous_tx_state = -1;
        previous_rx_state = -1;
        previous_drain_state = -1;
        previous_control_state = -1;
        previous_cdr_state = -1;
        previous_tx_line = -1;
        previous_rx_line = -1;
        previous_cdr_line = -1;
        previous_tx_line_cycle = vif.cycle_count;
        previous_rx_line_cycle = vif.cycle_count;
        previous_cdr_line_cycle = vif.cycle_count;
        previous_eb_level = -1;
        previous_strobe = 0;
        previous_edge_detect = 0;
        have_previous_strobe = 0;
        edge_pending = 0;
      end else if (vif.rst_n === 1'b1) begin
        if (reset_state_seen) begin
          reset_cg.sample(1);
          reset_state_seen = 0;
        end

        // TX output state and driven line pair.
        tx_line = raw_line_code({vif.dp, vif.dm});
        if (!$isunknown({vif.tx_valid, vif.tx_underrun}) && tx_line >= 0) begin
          current_tx_state = (int'(vif.tx_valid) << 5) |
                             (int'(vif.tx_underrun) << 4) | tx_line;
          if (current_tx_state != previous_tx_state) begin
            tx_state_cg.sample(
              int'(vif.tx_valid), int'(vif.tx_underrun), tx_line
            );
            previous_tx_state = current_tx_state;
          end
        end

        // Line-state source coverage: D+/D- TX output, external RX input,
        // and recovered CDR output. Sample on line changes only.
        if (tx_line >= 0 && tx_line != previous_tx_line) begin
          if (previous_tx_line >= 0) begin
            line_duration = int'(vif.cycle_count - previous_tx_line_cycle);
            if (line_duration > 0)
              line_duration_cg.sample(0, previous_tx_line, line_duration);
          end
          line_state_cg.sample(0, tx_line);
          previous_tx_line = tx_line;
          previous_tx_line_cycle = vif.cycle_count;
        end

        rx_line = raw_line_code({vif.analog_dp, vif.analog_dm});
        if (rx_line >= 0 && rx_line != previous_rx_line) begin
          if (previous_rx_line >= 0) begin
            line_duration = int'(vif.cycle_count - previous_rx_line_cycle);
            if (line_duration > 0)
              line_duration_cg.sample(1, previous_rx_line, line_duration);
          end
          line_state_cg.sample(1, rx_line);
          previous_rx_line = rx_line;
          previous_rx_line_cycle = vif.cycle_count;
        end

        cdr_line = raw_line_code({vif.cdr_dp_out, vif.cdr_dm_out});
        if (cdr_line >= 0 && cdr_line != previous_cdr_line) begin
          if (previous_cdr_line >= 0) begin
            line_duration = int'(vif.cycle_count - previous_cdr_line_cycle);
            if (line_duration > 0)
              line_duration_cg.sample(2, previous_cdr_line, line_duration);
          end
          line_state_cg.sample(2, cdr_line);
          previous_cdr_line = cdr_line;
          previous_cdr_line_cycle = vif.cycle_count;
        end

        // RX status is sampled on RX byte events and whenever status/state
        // changes. All inputs must be known before a coverage sample.
        if (!$isunknown({vif.rx_active, vif.rx_valid, vif.rx_sop, vif.rx_eop,
                         vif.rx_error, vif.rx_stuff_err, vif.rx_align_err,
                         vif.rx_line_err, vif.rx_sync_err, vif.rx_eb_overflow,
                         vif.rx_bus_reset, vif.line_state})) begin

          if (vif.rx_sop && vif.rx_eop)
            marker = 3;
          else if (vif.rx_sop)
            marker = 1;
          else if (vif.rx_eop)
            marker = 2;
          else
            marker = 0;

          error_kind = classify_rx_error_kind(
            vif.rx_stuff_err, vif.rx_align_err, vif.rx_line_err,
            vif.rx_sync_err, vif.rx_eb_overflow
          );
          rx_line = raw_line_code(vif.line_state);

          if (rx_line >= 0) begin
            current_rx_state = (int'(vif.rx_active) << 12) |
                               (int'(vif.rx_valid) << 11) |
                               (marker << 8) |
                               (int'(vif.rx_error) << 7) |
                               (error_kind << 3) |
                               (int'(vif.rx_bus_reset) << 2) | rx_line;

            if ((current_rx_state != previous_rx_state) ||
                ((vif.sie_clk_en === 1'b1) && (vif.rx_valid === 1'b1))) begin
              rx_status_cg.sample(
                int'(vif.rx_active), int'(vif.rx_valid), marker,
                int'(vif.rx_error), error_kind,
                int'(vif.rx_bus_reset), rx_line
              );
              previous_rx_state = current_rx_state;
            end
          end
        end

        // RX drain/SYNC recovery state. This is separate from packet status
        // because drain and sync-search may change between received bytes.
        if (!$isunknown({vif.ctrl_drain, vif.ctrl_sync_search_en,
                         vif.ctrl_line_j, vif.rx_active, vif.rx_valid,
                         vif.rx_eop})) begin
          current_drain_state = (int'(vif.ctrl_drain) << 5) |
                                (int'(vif.ctrl_sync_search_en) << 4) |
                                (int'(vif.ctrl_line_j) << 3) |
                                (int'(vif.rx_active) << 2) |
                                (int'(vif.rx_valid) << 1) |
                                int'(vif.rx_eop);
          if (current_drain_state != previous_drain_state) begin
            rx_drain_cg.sample(
              int'(vif.ctrl_drain), int'(vif.ctrl_sync_search_en),
              int'(vif.ctrl_line_j), int'(vif.rx_active),
              int'(vif.rx_valid), int'(vif.rx_eop)
            );
            previous_drain_state = current_drain_state;
          end
        end

        // Device/port/power/test-mode controls. No USB speed signal is read.
        if (!$isunknown({vif.connect_en, vif.pu_en, vif.hs_term_en,
                         vif.chirp_k_en, vif.resume_k_en, vif.suspended,
                         vif.bus_idle, vif.wakeup_req, vif.hs_squelch,
                         vif.test_mode_active, vif.test_sel})) begin
          // test_sel is meaningful only while test_mode_active is high.
          // When inactive, count it as normal mode even if a stale selector
          // value remains on the interface.
          selector_value = (vif.test_mode_active === 1'b1) ?
                           selector_class(vif.test_sel) : 0;
          current_control_state =
            (int'(vif.connect_en) << 17) |
            (int'(vif.pu_en) << 16) |
            (int'(vif.hs_term_en) << 15) |
            (int'(vif.chirp_k_en) << 14) |
            (int'(vif.resume_k_en) << 13) |
            (int'(vif.suspended) << 12) |
            (int'(vif.bus_idle) << 11) |
            (int'(vif.wakeup_req) << 10) |
            (int'(vif.hs_squelch) << 9) |
            (int'(vif.test_mode_active) << 8) |
            selector_value;

          if (current_control_state != previous_control_state) begin
            device_control_cg.sample(
              int'(vif.connect_en), int'(vif.pu_en),
              int'(vif.hs_term_en), int'(vif.chirp_k_en),
              int'(vif.resume_k_en), int'(vif.suspended),
              int'(vif.bus_idle), int'(vif.wakeup_req),
              int'(!vif.hs_squelch), int'(vif.test_mode_active),
              selector_value
            );
            previous_control_state = current_control_state;
          end
        end

        // CDR path, strobe source, edge detection and synchronizer pipeline.
        if (!$isunknown({vif.cdr_hs_en, vif.cdr_fsls_en,
                         vif.cdr_hs_strobe, vif.cdr_fsls_strobe,
                         vif.cdr_edge_detect, vif.cdr_strobe,
                         vif.analog_dp, vif.analog_dm,
                         vif.cdr_dp_out, vif.cdr_dm_out,
                         vif.cdr_hs_meta, vif.cdr_hs_ff,
                         vif.cdr_hs_out, vif.cdr_fsls_out})) begin
          path = classify_cdr_path(vif.cdr_hs_en, vif.cdr_fsls_en);
          strobe_source = classify_cdr_strobe_source(
            vif.cdr_hs_strobe, vif.cdr_fsls_strobe
          );
          if ((path >= 0) && (strobe_source >= 0)) begin
            current_cdr_state =
              (path << 24) | (strobe_source << 20) |
              (int'(vif.cdr_edge_detect) << 19) |
              (int'(vif.cdr_strobe) << 18) |
              (int'(vif.analog_dp) << 17) | (int'(vif.analog_dm) << 16) |
              (int'(vif.cdr_hs_meta) << 14) |
              (int'(vif.cdr_hs_ff) << 12) |
              (int'(vif.cdr_hs_out) << 10) |
              (int'(vif.cdr_fsls_out) << 8) |
              (int'(vif.cdr_dp_out) << 1) | int'(vif.cdr_dm_out);

            if (current_cdr_state != previous_cdr_state) begin
              cdr_cg.sample(
                path, strobe_source,
                int'(vif.cdr_edge_detect), int'(vif.cdr_strobe),
                raw_line_code({vif.analog_dp, vif.analog_dm}),
                raw_line_code({vif.cdr_dp_out, vif.cdr_dm_out}),
                int'(vif.cdr_hs_meta), int'(vif.cdr_hs_ff),
                int'(vif.cdr_hs_out), int'(vif.cdr_fsls_out)
              );
              previous_cdr_state = current_cdr_state;
            end
          end
        end

        // CDR global strobe period and edge-to-strobe latency. Only actual
        // rising events are counted; no speed field is used.
        if (!$isunknown({vif.cdr_strobe, vif.cdr_edge_detect})) begin
          if ((vif.cdr_edge_detect === 1'b1) && !previous_edge_detect) begin
            edge_pending = 1;
            edge_cycle = vif.cycle_count;
          end

          if ((vif.cdr_strobe === 1'b1) && !previous_strobe) begin
            if (have_previous_strobe) begin
              period = int'(vif.cycle_count - previous_strobe_cycle);
              if (period > 0)
                cdr_period_cg.sample(period);
            end
            previous_strobe_cycle = vif.cycle_count;
            have_previous_strobe = 1;

            if (edge_pending) begin
              latency = int'(vif.cycle_count - edge_cycle);
              if (latency >= 0)
                cdr_latency_cg.sample(latency);
              cdr_strobe_result_cg.sample(0);
              edge_pending = 0;
            end
          end

          if (edge_pending &&
              ((vif.cycle_count - edge_cycle) > 640)) begin
            cdr_strobe_result_cg.sample(1);
            edge_pending = 0;
          end

          previous_strobe = (vif.cdr_strobe === 1'b1);
          previous_edge_detect = (vif.cdr_edge_detect === 1'b1);
        end

        // Elastic-buffer occupancy is sampled only when the level changes.
        if (!$isunknown(vif.phy01_eb_level)) begin
          current_eb = int'(vif.phy01_eb_level);
          if ((current_eb >= 0) && (current_eb != previous_eb_level)) begin
            eb_level_cg.sample(current_eb);
            previous_eb_level = current_eb;
          end
        end
      end
    end
  endtask

  task run_phase(uvm_phase phase);
    fork
      sample_tx_interface();
      sample_phy_interface();
    join
  endtask

  // The inherited subscriber analysis_export is not used. The environment
  // connects the four explicit analysis imports above. Implement write() to
  // satisfy uvm_subscriber's interface.
  function void write(usb_packet t);
  endfunction

  function void report_phase(uvm_phase phase);
    super.report_phase(phase);

    `uvm_info("USB_COVERAGE_SUMMARY",
      $sformatf(
        "packet=%0.2f%% byte=%0.2f%% tx_beat=%0.2f%% tx_stall=%0.2f%% tx_state=%0.2f%% tx_wire=%0.2f%% rx_status=%0.2f%% rx_drain=%0.2f%% line_state=%0.2f%% line_duration=%0.2f%% cdr=%0.2f%% cdr_period=%0.2f%% cdr_latency=%0.2f%% cdr_strobe_result=%0.2f%% device_control=%0.2f%% eb_level=%0.2f%% reset=%0.2f%%",
        packet_cg.get_inst_coverage(),
        byte_cg.get_inst_coverage(),
        tx_beat_cg.get_inst_coverage(),
        tx_stall_cg.get_inst_coverage(),
        tx_state_cg.get_inst_coverage(),
        tx_wire_cg.get_inst_coverage(),
        rx_status_cg.get_inst_coverage(),
        rx_drain_cg.get_inst_coverage(),
        line_state_cg.get_inst_coverage(),
        line_duration_cg.get_inst_coverage(),
        cdr_cg.get_inst_coverage(),
        cdr_period_cg.get_inst_coverage(),
        cdr_latency_cg.get_inst_coverage(),
        cdr_strobe_result_cg.get_inst_coverage(),
        device_control_cg.get_inst_coverage(),
        eb_level_cg.get_inst_coverage(),
        reset_cg.get_inst_coverage()
      ), UVM_LOW)
  endfunction

endclass


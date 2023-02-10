class usb_env extends uvm_env;
  `uvm_component_utils(usb_env)

  sie_agent       sie;
  usb_agent       usb;
  usb_scoreboard  scb;
  usb_coverage    cov;

  function new(string name, uvm_component parent);
    super.new(name, parent);
  endfunction

  function void build_phase(uvm_phase phase);
    super.build_phase(phase);

    sie = sie_agent::type_id::create("sie", this);
    usb = usb_agent::type_id::create("usb", this);
    scb = usb_scoreboard::type_id::create("scb", this);
    cov = usb_coverage::type_id::create("cov", this);
  endfunction

  function void connect_phase(uvm_phase phase);
    super.connect_phase(phase);

    // SIE driver requests are used by the scoreboard.
    sie.drv.requested_ap.connect(scb.requested_tx_imp);

    // Actual SIE TX and PHY RX packet observations feed the scoreboard.
    sie.mon.tx_ap.connect(scb.sie_tx_imp);
    sie.mon.rx_ap.connect(scb.sie_rx_imp);

    // Functional coverage uses transactions observed at the DUT interfaces.
    sie.mon.tx_ap.connect(cov.tx_imp);
    sie.mon.rx_ap.connect(cov.rx_imp);

    // Peer packets are stimulus, not proof of successful PHY reception.
    usb.peer.sent_ap.connect(scb.peer_rx_imp);
    usb.peer.sent_ap.connect(cov.rx_stim_imp);

    // Captured DUT D+/D- output frames feed the scoreboard and wire coverage.
    usb.mon.ap.connect(scb.wire_tx_imp);
    usb.mon.ap.connect(cov.wire_imp);
  endfunction
endclass


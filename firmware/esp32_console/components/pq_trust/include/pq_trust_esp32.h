#ifndef PQ_TRUST_ESP32_H
#define PQ_TRUST_ESP32_H

/* Tell the trust port whether the Wi-Fi/Bluetooth radio is running. While it is, the hardware RNG is
 * already fed by the RF subsystem and must not be switched to the SAR-ADC noise source (that is only
 * for a quiet radio); with it off, trust_port_random() enables that source itself. */
void pq_trust_set_rf_active(int on);

#endif

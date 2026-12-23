# dev-1084_MuddyWater is the same GTI actor as MuddyWater

GTI resolves both to collection **MuddyWater** (`threat-actor--a29af069-03c3-4534-b78b-7d1a77ea085b`):
dev-1084_MuddyWater matches one of its alt_names.

GTI-sourced IOCs are therefore written only to
`Iran/MuddyWater/MuddyWater_Master_Intel.csv`,
to avoid duplicating every indicator across two files - which would
double-count them on the malicious side of the fidelity index.

This folder's own hand-seeded intel is left untouched; the separate folder
is kept deliberately where the vendor taxonomies differ (see NOTES.md).

Full GTI alt_names: ATK51; Boggy Serpens; COBALT ULSTER; Earth Vetala; G0069; Mango Sandstorm; MERCURY; MUDDY ION; MUDDYCOAST; Seedworm; Static Kitten; TA450; TEMP.Zagros

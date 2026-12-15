export const SEVERITY_COLOR: Record<string, string> = {
  critical: "text-[#F87171] bg-[#F87171]/10 border-[#F87171]/30",
  high:     "text-[#FBBF24] bg-[#FBBF24]/10 border-[#FBBF24]/30",
  medium:   "text-[#22D3EE] bg-[#22D3EE]/10 border-[#22D3EE]/30",
  low:      "text-[#3B82F6] bg-[#3B82F6]/10 border-[#3B82F6]/30",
  info:     "text-[#94A3B8] bg-[#94A3B8]/10 border-[#94A3B8]/30",
};

export const STATUS_COLOR: Record<string, string> = {
  open:           "text-[#F87171]",
  triaging:       "text-[#FBBF24]",
  in_progress:    "text-[#22D3EE]",
  resolved:       "text-[#34D399]",
  closed:         "text-[#94A3B8]",
  false_positive: "text-[#3B82F6]",
};

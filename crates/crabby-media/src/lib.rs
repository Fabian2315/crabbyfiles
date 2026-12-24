//! Crabby Media — music/video player and library for the Crabby
//! suite, on the Crabby UI engine (own platform/render/text/theme
//! crates, pure Rust, no C/frameworks/webview).
//!
//! Core:
//! - [`library`]: recursive folder scan, catalog, search/filter/sort,
//!   album/artist grouping.
//! - [`track`]: media-kind classification, ID3v2/FLAC tag overlay via
//!   the explorer's preview parsers, plus own duration readers
//!   (ID3 TLEN, FLAC STREAMINFO, WAV RIFF, MP4 mvhd, AVI avih).
//! - [`playlist`]: playlists and recently-played history.
//! - [`player`]: queue, shuffle (deterministic), repeat, seek,
//!   history-aware previous, volume/mute, end-of-track rules.
//! - [`subtitles`]: sidecar discovery, SRT/WebVTT/ASS cue parsing,
//!   embedded Matroska and MP4/M4A text-subtitle and
//!   CEA-608/708 caption cue extraction,
//!   language/forced/HI flags, track selection.
//! - [`decoder`] / [`flac`] / [`mp3`] / [`ogg`] / [`vorbis`] /
//!   [`opus`] / [`aac`]: pure-Rust decoding. WAV/PCM (incl. IMA/MS
//!   ADPCM), AIFF/AIFC, FLAC, Ogg FLAC (RFC 5334 packets
//!   reassembled into the FLAC decoder), and Ogg Vorbis
//!   floor-0/1 (setup/floor/residue/IMDCT in
//!   [`vorbis`]) decode to f32 PCM; MPEG Layers I/II/III (MP3,
//!   ISO tables in [`mp3_l3_tables`], reservoir/granule decode
//!   in [`mp3_synth`]) synthesize PCM. Ogg Opus is indexed
//!   (exact duration/tags/seek map) but not exposed for
//!   playback synthesis yet, and says so; [`opus`] is packet
//!   framing, [`silk`] parses the SILK/Hybrid LP layer
//!   through the first frame's reconstructed LSFs, decoded
//!   excitation, cross-frame LSF interpolation state, and
//!   LSF-to-LPC conversion + LPC synthesis filter
//!   (unvoiced/inactive first-frame composition only; no
//!   LTP synthesis, no PCM),
//!   and [`celt`] decodes CELT range-coded
//!   header/energies/allocation plus PVQ/IMDCT synthesis
//!   producing real PCM (design: `docs/OPUS_CELT_DESIGN.md`),
//!   but not yet bit-exact at high rates / 20 ms frames.
//!   Neither makes Opus decodable yet (`decodable()` false).
//!   Raw ADTS AAC ([`aac`]) is parsed and frame-indexed
//!   (exact duration/bitrate/seek cues, AudioSpecificConfig
//!   incl. SBR/PS and GA flags). The synthesis filterbank
//!   ([`aac_synth`]: inverse quantization, IMDCT, sine/KBD
//!   windows, all four window sequences, overlap-add,
//!   perfect-reconstruction tested) is now fed by Huffman
//!   spectral/scalefactor decoding, section/grouping data,
//!   element parsing, pulse data, mid/side stereo, PNS,
//!   intensity stereo and TNS ([`aac_spectral`] + normative
//!   [`aac_tables`], ffmpeg AAC-LC fixtures matching
//!   reference PCM), and AAC-LC ADTS streams up to 8 channels
//!   and MP4/M4A AAC tracks play ([`mp4::index_aac_frames`]
//!   + [`mp4::Mp4AacDecoder`], ffmpeg M4A fixtures matching
//!   reference PCM); other AAC profiles/layouts
//!   (multichannel, Main/SSR/LTP) stay indexed-only;
//!   HE-AAC SBR extension payloads are parsed and
//!   envelope-decoded ([`aac_sbr`]: header/grid/dtdf, band
//!   tables, envelope/noise Huffman data, QMF
//!   analysis/synthesis, patch map, limiter table,
//!   dequantization, envelope gains and HF generation with
//!   inverse filtering, gain smoothing and noise/sinusoid
//!   addition) and wired into the ADTS decoder: implicit
//!   SBR is probed from the first frames and decodes to
//!   2x-rate PCM via a per-channel `SbrHfGenerator`, with
//!   concealed SBR failures surfaced via `sbr_error`.
//!   Parametric Stereo ([`aac_ps`]: IID/ICC/IPD/OPD
//!   Huffman parameter decoding plus decorrelation/
//!   mixing synthesis over the SBR QMF slots) is wired
//!   for mono-core implicit HE-AAC v2 in ADTS: stereo
//!   output at twice the core rate, malformed PS
//!   concealed and recorded; the synthesis is not the
//!   normative hybrid filterbank and no encoder-produced
//!   HE-AAC v2 fixture has cross-checked it yet.
//!   ALAC-in-MP4/M4A
//!   ([`alac`] + [`mp4::index_alac_frames`]) parses the
//!   full magic cookie, indexes frames from the sample
//!   tables (exact coded samples/seek cues) and
//!   synthesizes PCM (Rice/Golomb, LPC, matrixing),
//!   verified lossless against ffmpeg fixtures.
//! - [`output`]: engine thread + PCM sinks — ALSA direct via
//!   `/dev/snd` ioctls (no libasound), raw pipe to aplay/paplay/
//!   pw-cat, or honest decode-only when no device exists.
//!   Position is tied to decoded samples accepted by the sink.
//! - [`resample`]: streaming windowed-sinc (Kaiser) sample-rate
//!   conversion; the engine retries a rate-rejecting device at
//!   standard rates behind it instead of dropping to silence.
//!
//! - [`smart`]: rule-based smart playlists (match all/any, sort,
//!   limit, presets, text persistence) over library + track stats.
//! - [`analysis`]: waveform buckets, loudness (peak/RMS/crest dBFS),
//!   Hann-windowed radix-2 FFT, log-band spectrogram, spectral
//!   centroid from decoded/synthetic PCM.
//!
//! Video ([`video`]): AVI and MP4/MOV demux with frame indexes;
//! Motion JPEG and raw (RGB/YUV) frames decode to images, and a
//! decodable audio track (PCM/ADPCM/MP3) plays through the same
//! engine. Inter-frame codecs (H.264 etc.) are indexed only and
//! say so. Matroska/WebM ([`matroska`]) demux at probe level:
//! container/track/chapter/duration metadata is real and
//! embedded text subtitle cues are extracted from Clusters,
//! but video/audio frames are not extracted and no enclosed
//! video/audio codec decodes. Session state (playlists, recent, queue/position, volume,
//! shuffle/repeat) persists locally via [`persist`]. The demo catalog keeps [`player::StubOutput`]; real
//! folders use the engine. The binary (`src/main.rs`) renders the library +
//! now-playing UI (with decoded waveform) over the demo catalog,
//! or a real folder when given paths. `--probe <file>` decodes a
//! file headlessly and prints codec/format/duration/peak stats.

pub mod aac;
pub mod aac_ps;
pub mod aac_sbr;
pub mod aac_spectral;
pub mod aac_synth;
pub mod aac_tables;
pub mod agent;
pub mod alac;
pub mod analysis;
pub mod bounded;
pub(crate) mod cea608;
pub(crate) mod cea708;
pub mod celt;
pub mod celt_synth;
#[cfg(test)]
mod corpus_tests;
pub mod decoder;
pub mod demo;
pub mod dsp;
pub mod flac;
pub mod h264;
pub mod h264_recon;
#[cfg(test)]
mod hostile_tests;
pub mod i18n;
pub mod library;
pub mod lyrics;
pub mod matroska;
pub mod mp3;
pub mod mp3_l3_tables;
pub mod mp3_synth;
pub mod mp4;
pub mod ogg;
pub mod opus;
pub mod output;
pub mod persist;
pub mod player;
pub mod playlist;
pub mod playlist_io;
pub mod resample;
pub mod settings;
pub mod silk;
pub mod smart;
pub mod subtitles;
pub mod track;
pub mod video;
pub mod vorbis;

pub use aac::{
    adts_crc16, adts_raw_block_offsets, audio_object_type_label, channel_config_channels,
    channel_config_label, looks_like_adts, parse_adts_header, parse_audio_specific_config,
    verify_adts_frame_crc, AacDecoder, AacProfile, AdtsCrcStatus, AdtsCue, AdtsFrameEntry,
    AdtsHeader, AdtsIndex, AudioSpecificConfig, GaSpecificConfig, AAC_SAMPLE_RATES,
};
pub use aac_ps::{
    parse_ps_data, ps_icc_value, ps_iid_ratio, PsAllpassDecorrelator, PsDecoded, PsFrame, PsHeader,
    PsHybridAnalysis, PsHybridBand, PsHybridFrame, PsHybridGeometry, PsHybridSynthesis,
    PsPrevState, PsSynthesizer, PS_DECORRELATOR_COEFFS, PS_HYBRID_BANDS, PS_HYBRID_BLOCK_SLOTS,
    PS_QMF_BANDS,
};
pub use aac_sbr::{
    apply_sbr_patches, compute_sbr_envelope_gains, decode_sbr_extension_data,
    decode_sbr_extension_data_with_ps, dequantize_sbr_coupled_envelope,
    dequantize_sbr_coupled_noise, dequantize_sbr_envelope, dequantize_sbr_noise,
    derive_sbr_band_tables, derive_sbr_limiter_bands, derive_sbr_patches, derive_sbr_time_grid,
    parse_sbr_extension_data, sbr_chirp_factor, sbr_envelope_borders, sbr_extension_id_label,
    sbr_frame_data, sbr_qmf_prototype, SbrBandTables, SbrChannelData, SbrChannelGrid, SbrDecoded,
    SbrEnvelopeGains, SbrExtension, SbrFrameClass, SbrFrameData, SbrHeader, SbrHfAdjuster,
    SbrHfFrame, SbrHfGenerator, SbrPatch, SbrPrevChannel, SbrQmfAnalysis, SbrQmfSample,
    SbrQmfSynthesis, SbrSynthesizer, SbrTimeGrid, EXT_SBR_DATA, EXT_SBR_DATA_CRC, SBR_SAMPLE_RATES,
};
pub use aac_spectral::{
    aac_tns_lpc_coefficients, aac_tns_max_bands, aac_tns_max_order,
    aac_tns_reflection_coefficients, decode_raw_data_block, decode_raw_data_block_with_state,
    decode_spectral_tuple, scan_program_config, AacChannel, AacElementKind, AacElementSpan,
    AacIcsInfo, AacPceElement, AacProgramConfig, AacRawDataBlock, AacTnsFilter, AacTools,
    AacToolsState, AacUnappliedTools, SbrPayloadSpan,
};
pub use aac_synth::{
    aac_imdct, aac_inverse_quantize, aac_window, AacFilterbank, AacWindowSequence, AacWindowShape,
    AAC_FRAME_SAMPLES, AAC_LONG_COEFFS, AAC_SHORT_COEFFS,
};
pub use agent::{ActionInfo, AgentApi, AgentPermissions, AuditEntry};
pub use alac::{AlacConfig, AlacDecoder};
pub use analysis::{
    dominant_frequency, downmix, fft_magnitudes, loudness, spectral_centroid, spectrogram,
    synthetic_pcm, waveform_buckets, zero_crossing_rate, Loudness, Spectrogram, WaveBucket,
};
pub use bounded::{
    read_file_capped, read_text_capped, MAX_AUDIO_FILE_BYTES, MAX_SUBTITLE_FILE_BYTES,
    MAX_VIDEO_FILE_BYTES,
};
pub use celt::{
    celt_end_band, finalise_energies, CeltAllocation, CeltEnergyState, CeltFrameAnalysis,
    CeltHeader, RangeDecoder,
};
pub use celt_synth::CeltDecoder;
pub use decoder::{
    open_decoder, probe_audio, waveform_peaks, AudioFormat, AudioInfo, DecodeError, DecodeResult,
    Decoder,
};
pub use dsp::{
    crossfade_gains, crossfade_mix, normalize_gain, sleep_fade_gain, varispeed, DspConfig,
    Equalizer, EQ_BANDS_HZ,
};
pub use h264::{
    parse_annex_b_access_units, parse_avcc, parse_cabac_b_slice, parse_cabac_i_slice,
    parse_cabac_p_slice, parse_cavlc_i_slice, parse_cavlc_slice, parse_nal_header, parse_pps,
    parse_slice_header, parse_sps, split_annex_b, split_length_prefixed, AccessUnitInfo,
    AvccConfig, CabacMacroblockInfo, CabacSlice, CavlcBlock, CavlcISlice, CavlcSlice, InterMbKind,
    IntraMbKind, MacroblockInfo, MacroblockKind, MbPartition, NalHeader, NalType, Pps, SliceHeader,
    SliceType, Sps, VuiParams,
};
pub use h264_recon::{
    chroma_qp, predict_intra_16x16, predict_intra_4x4, predict_intra_8x8, predict_intra_chroma,
    reconstruct_cabac_i_picture, reconstruct_cavlc_i_picture, residual_4x4, residual_8x8,
    IntraNeighbours, ReconFrame, ReconMb,
};
pub use library::{Library, Query, ScanOptions, ScanReport, SortOrder};
pub use lyrics::{
    embedded_from_bytes as embedded_lyrics_from_bytes, load_embedded as load_embedded_lyrics,
    load_for_track as load_lyrics_for_track, load_sidecar as load_sidecar_lyrics, parse_lrc,
    LyricLine, Lyrics,
};
pub use matroska::{
    codec_label as matroska_codec_label, embedded_subtitle_codec_supported, extract_frames,
    extract_subtitle_cues, looks_like_ebml, parse_matroska, Chapter, DocType, MatroskaError,
    MatroskaFrame, MatroskaFrameExtraction, MatroskaInfo, MatroskaSubtitleCue,
    MatroskaSubtitleCues, MatroskaSubtitleExtraction, MatroskaTrack, SkippedSubtitleTrack,
    TrackKind as MatroskaTrackKind,
};
pub use mp4::{
    codec_label as mp4_codec_label,
    embedded_subtitle_codec_supported as mp4_embedded_subtitle_codec_supported,
    extract_subtitle_cues as extract_mp4_subtitle_cues, index_aac_frames, index_alac_frames,
    looks_like_isobmff, parse_mp4, probe_mp4_path, AacCue, AacFrameEntry, AacFrameIndex, AlacCue,
    AlacFrameEntry, AlacFrameIndex, EsdsInfo, Mp4AacDecoder, Mp4Chapter, Mp4Cover, Mp4Error,
    Mp4Info, Mp4Metadata, Mp4SkippedSubtitleTrack, Mp4SubtitleCue, Mp4SubtitleCues,
    Mp4SubtitleExtraction, Mp4Track, TrackKind as Mp4TrackKind,
};
pub use ogg::{
    demux_ogg, opus_packet_samples, parse_ogg, parse_opus_toc, probe_ogg_head, OggCodec,
    OggDecoder, OggDemux, OggDemuxInfo, OggFile, OggIndex, OggPacket, OggStreamInfo,
    VorbisSetupSummary,
};
pub use opus::{parse_opus_head, parse_opus_packet, OpusHead, OpusMode, OpusPacket};
pub use output::{Engine, EngineOutput, NullSink, PcmSink, PipeSink, ResamplingSink};
pub use persist::{
    apply as apply_media_state, capture as capture_media_state, default_state_path,
    load as load_media_state, save as save_media_state,
    save_with_report as save_media_state_with_report, MediaState, RestoreReport, SaveOutcome,
    SerializeReport,
};
pub use player::{AudioOutput, OutputBackend, PlaybackState, Player, RepeatMode, StubOutput};
pub use playlist::{Playlist, RecentlyPlayed};
pub use playlist_io::{
    export_m3u, export_pls, export_xspf, normalize_path, parse_m3u, parse_playlist, parse_pls,
    parse_xspf, playlist_from_import, relative_path, resolve_import, ExportReport, ImportReport,
    ParsedPlaylist, PlaylistEntry, PlaylistFormat, MAX_PLAYLIST_BYTES, MAX_PLAYLIST_ENTRIES,
};
pub use resample::Resampler;
pub use settings::{EqPreset, MediaSettings, NormalizeMode, OutputSink};
pub use silk::{
    interpolate_lsf_q15, lpc_synthesize, lsf_to_lpc_q12, parse_silk_frame,
    reconstruct_excitation_q23, reconstruct_lsf_q15, silk_config, silk_lsf_halves,
    synthesize_first_frame_lpc, SilkConfig, SilkExcitation, SilkFirstFrame, SilkFrame,
    SilkLpcCoefficients, SilkLsfHalves, SilkLsfState, SilkSignalType,
};
pub use smart::{
    presets as smart_presets, stats_from_recent, MatchMode, Rule, RuleField, RuleOp, RuleValue,
    SmartPlaylist, SmartSort, SmartTextReport, StatsMap, TrackStats,
};
pub use subtitles::{
    embedded_from_mp4, load_embedded_cues, Cue, CueSheet, SubtitleFormat, SubtitleSelection,
    SubtitleTrack,
};
pub use track::{
    classify_extension, classify_path, extract_cover_art, format_duration, is_isobmff_path,
    CoverArt, MediaKind, Track,
};
pub use video::{
    looks_like_video_container, open_video, probe_video, VideoAudioInfo, VideoDecoder, VideoInfo,
};
pub use vorbis::{VorbisDecoder, VorbisSetup};

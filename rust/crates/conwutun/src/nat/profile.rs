//! Use the driver's pure six-sample classifier so admission can repeat the
//! entire fit, including the order and the per-IP partition, from signed data.
pub use conwutun_platform::admission::profile::{COUNT, Mapping, PerIpMapping, WIDTHS, classify};

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::SocketAddr;
    fn series(p: [u16; 6]) -> [SocketAddr; 6] {
        p.map(|x| SocketAddr::from(([192, 0, 2, 1], x)))
    }
    #[test]
    fn detector_reports_uncertainty_and_never_reorders() {
        assert_eq!(classify(series([65535; 6])), Mapping::Eim { port: 65535 });
        for step in [1, 2, 7, 17, 241, 1000] {
            let p = std::array::from_fn(|i| 18000 + step * i as u16);
            assert_eq!(
                classify(series(p)),
                Mapping::DeltaEdm {
                    step,
                    jitter: 0,
                    last_port: p[5],
                    confidence: 1000
                }
            );
        }
        assert!(matches!(
            classify(series([8185, 8187, 8190, 8192, 8194, 8196])),
            Mapping::DeltaEdm {
                step: 2,
                jitter: 1,
                confidence: 909,
                ..
            }
        ));
        assert!(matches!(
            classify(series([7800, 7801, 7802, 7805, 7804, 7803])),
            Mapping::PbaRandom { .. }
        ));
        assert!(matches!(
            classify(series([35000, 35001, 35000, 35000, 35001, 35001])),
            Mapping::Inconclusive
        ));
        assert!(matches!(
            classify(series([11001, 12003, 55114, 61221, 21001, 40003])),
            Mapping::WideRandomEdm { .. }
        ));
        let mut v = series([16000; 6]);
        v[1] = SocketAddr::from(([192, 0, 2, 2], 16000));
        assert_eq!(classify(v), Mapping::Inconclusive);
        v[4] = v[1];
        assert!(matches!(classify(v), Mapping::SmallPoolMultiIp { .. }));
    }
    #[test]
    fn prefix_widths_cover_boundaries_without_claiming_uniqueness() {
        for w in WIDTHS {
            let p = [0, w - 1, 13, w / 2, 5, w - 7].map(|k| 49152 + k);
            assert_eq!(
                classify(series(p)),
                Mapping::PbaRandom {
                    block_base: 49152,
                    block_width: w,
                    observed_ports: p,
                }
            );
            let p = std::array::from_fn(|i| 49152 + (w - 10 + i as u16 * (w / 4 + 1)) % w);
            assert!(matches!(classify(series(p)), Mapping::PbaSequential { .. }));
        }
        assert_eq!(
            classify(series([49151, 49152, 49154, 49150, 49153, 49152])),
            Mapping::Inconclusive
        );
    }
}

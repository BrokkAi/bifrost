  WHERE EXISTS(SELECT 1 FROM temp.selected_rust_unplaced_gaps AS unplaced
               WHERE unplaced.summary_id=walk.summary_id AND unplaced.subject=walk.module_path)
     OR EXISTS(SELECT 1 FROM temp.rust_unit_summary_placements AS placed
               CROSS JOIN main.resolution_unit_summary_members AS member
                ON member.summary_id=placed.summary_id AND member.member_ordinal=placed.member_ordinal
               WHERE placed.summary_id=walk.summary_id AND placed.module_path=walk.module_path
                 AND (EXISTS(SELECT 1 FROM temp.selected_resolution_overlay_masks AS mask
                             WHERE mask.storage_language='rust'
                               AND mask.persisted_relative_path=member.rel_path)
                   OR EXISTS(SELECT 1 FROM temp.selected_resolution_content_mounts AS mount
                             WHERE mount.storage_language='rust'
                               AND mount.persisted_relative_path=member.rel_path)))
     OR
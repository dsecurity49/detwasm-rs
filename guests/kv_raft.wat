;; Reproducible WebAssembly Text (WAT) source disassembled from guests/kv_raft.wasm
;; Compile with: wasm-tools parse guests/kv_raft.wat -o guests/kv_raft.wasm
(module
  (type (;0;) (func (result i64)))
  (type (;1;) (func (param i32 i32 i32 i32 i32) (result i32)))
  (type (;2;) (func (param i32 i32 i32)))
  (type (;3;) (func (param i32 i32 i32 i32)))
  (type (;4;) (func))
  (type (;5;) (func (param i32 i32) (result i32)))
  (type (;6;) (func (param i32 i32 i32 i32 i32)))
  (type (;7;) (func (result i32)))
  (type (;8;) (func (param i32) (result i32)))
  (import "env" "clock_now" (func $clock_now (;0;) (type 0)))
  (import "env" "rand_u64" (func $rand_u64 (;1;) (type 0)))
  (import "env" "send_msg" (func $send_msg (;2;) (type 1)))
  (import "env" "log_commit" (func $log_commit (;3;) (type 2)))
  (memory (;0;) 1 1)
  (export "memory" (memory 0))
  (export "init" (func 7))
  (export "on_tick" (func 8))
  (export "on_client_write" (func 9))
  (export "on_message" (func 10))
  (export "get_role" (func 11))
  (export "get_term" (func 12))
  (export "get_commit_count" (func 13))
  (export "get_kv" (func 14))
  (func $next_timeout (;4;) (type 0) (result i64)
    i64.const 80
    call $rand_u64
    i64.const 100
    i64.rem_u
    i64.add
  )
  (func $broadcast (;5;) (type 3) (param $msg_type i32) (param $term i32) (param $key i32) (param $val i32)
    (local $p i32) (local $self i32) (local $n i32)
    i32.const 0
    i32.load
    local.set $self
    i32.const 4
    i32.load
    local.set $n
    i32.const 0
    local.set $p
    block $done
      loop $loop
        local.get $p
        local.get $n
        i32.ge_s
        br_if $done
        local.get $p
        local.get $self
        i32.ne
        if ;; label = @3
          local.get $p
          local.get $msg_type
          local.get $term
          local.get $key
          local.get $val
          call $send_msg
          drop
        end
        local.get $p
        i32.const 1
        i32.add
        local.set $p
        br $loop
      end
    end
  )
  (func $apply_kv (;6;) (type 2) (param $term i32) (param $key i32) (param $val i32)
    (local $slot i32)
    local.get $key
    i32.const 63
    i32.and
    i32.const 2
    i32.shl
    local.set $slot
    i32.const 4352
    local.get $slot
    i32.add
    local.get $val
    i32.store
    i32.const 4608
    local.get $slot
    i32.add
    local.get $term
    i32.store
  )
  (func (;7;) (type 2) (param $node_id i32) (param $num_nodes i32) (param $bug_mode i32)
    (local $now i64)
    call $clock_now
    local.set $now
    i32.const 0
    local.get $node_id
    i32.store
    i32.const 4
    local.get $num_nodes
    i32.store
    i32.const 8
    i32.const 0
    i32.store
    i32.const 12
    i32.const 0
    i32.store
    i32.const 16
    local.get $now
    i64.store
    i32.const 24
    call $next_timeout
    i64.store
    i32.const 44
    i32.const 0
    i32.store
    i32.const 48
    local.get $bug_mode
    i32.store
    i32.const 56
    i64.const 0
    i64.store
    i32.const 4116
    i32.load
    i32.eqz
    if ;; label = @1
      i32.const 4096
      i32.const 0
      i32.store
      i32.const 4100
      i32.const -1
      i32.store
      i32.const 4104
      i32.const 0
      i32.store
      i32.const 4108
      i32.const 0
      i32.store
      i32.const 4112
      i32.const 0
      i32.store
      i32.const 4116
      i32.const 1
      i32.store
    end
  )
  (func (;8;) (type 4)
    (local $now i64) (local $role i32) (local $term i32) (local $self i32)
    call $clock_now
    local.set $now
    i32.const 8
    i32.load
    local.set $role
    i32.const 4096
    i32.load
    local.set $term
    i32.const 0
    i32.load
    local.set $self
    local.get $role
    i32.const 2
    i32.eq
    if ;; label = @1
      i32.const 3
      local.get $term
      local.get $self
      i32.const 0
      call $broadcast
      i32.const 44
      i32.load
      if ;; label = @2
        i32.const 4
        local.get $term
        i32.const 32
        i32.load
        i32.const 36
        i32.load
        call $broadcast
      end
    else
      local.get $now
      i32.const 16
      i64.load
      i64.sub
      i32.const 24
      i64.load
      i64.ge_s
      if ;; label = @2
        local.get $term
        i32.const 1
        i32.add
        local.set $term
        i32.const 4096
        local.get $term
        i32.store
        i32.const 8
        i32.const 1
        i32.store
        i32.const 4100
        local.get $self
        i32.store
        i32.const 12
        i32.const 1
        local.get $self
        i32.shl
        i32.store
        i32.const 16
        local.get $now
        i64.store
        i32.const 24
        call $next_timeout
        i64.store
        i32.const 1
        local.get $term
        local.get $self
        i32.const 0
        call $broadcast
      end
    end
  )
  (func (;9;) (type 5) (param $key i32) (param $val i32) (result i32)
    (local $now i64) (local $term i32) (local $self i32)
    i32.const 8
    i32.load
    i32.const 2
    i32.ne
    if ;; label = @1
      i32.const 0
      return
    end
    call $clock_now
    local.set $now
    i32.const 4096
    i32.load
    local.set $term
    i32.const 0
    i32.load
    local.set $self
    i32.const 48
    i32.load
    i32.const 1
    i32.eq
    local.get $now
    i32.const 56
    i64.load
    i64.sub
    i64.const 250
    i64.lt_s
    i32.and
    if ;; label = @1
      local.get $term
      local.get $key
      local.get $val
      call $apply_kv
      i32.const 4104
      i32.const 4104
      i32.load
      i32.const 1
      i32.add
      i32.store
      i32.const 4108
      local.get $term
      i32.store
      i32.const 4112
      local.get $val
      i32.store
      local.get $term
      local.get $key
      local.get $val
      call $log_commit
      i32.const 4
      local.get $term
      local.get $key
      local.get $val
      call $broadcast
      i32.const 1
      return
    end
    i32.const 32
    local.get $key
    i32.store
    i32.const 36
    local.get $val
    i32.store
    i32.const 40
    i32.const 1
    local.get $self
    i32.shl
    i32.store
    i32.const 44
    i32.const 1
    i32.store
    i32.const 4
    local.get $term
    local.get $key
    local.get $val
    call $broadcast
    i32.const 1
  )
  (func (;10;) (type 6) (param $src i32) (param $msg_type i32) (param $term i32) (param $key i32) (param $val i32)
    (local $now i64) (local $cur_term i32) (local $self i32) (local $mask i32) (local $quorum i32)
    call $clock_now
    local.set $now
    i32.const 4096
    i32.load
    local.set $cur_term
    i32.const 0
    i32.load
    local.set $self
    i32.const 4
    i32.load
    i32.const 2
    i32.div_s
    i32.const 1
    i32.add
    local.set $quorum
    local.get $term
    local.get $cur_term
    i32.gt_s
    if ;; label = @1
      local.get $term
      local.set $cur_term
      i32.const 4096
      local.get $cur_term
      i32.store
      i32.const 8
      i32.const 0
      i32.store
      i32.const 4100
      i32.const -1
      i32.store
      i32.const 12
      i32.const 0
      i32.store
      i32.const 44
      i32.const 0
      i32.store
    end
    local.get $msg_type
    i32.const 1
    i32.eq
    if ;; label = @1
      local.get $term
      local.get $cur_term
      i32.ge_s
      i32.const 4100
      i32.load
      i32.const -1
      i32.eq
      i32.const 4100
      i32.load
      local.get $src
      i32.eq
      i32.or
      i32.and
      if ;; label = @2
        i32.const 4100
        local.get $src
        i32.store
        i32.const 16
        local.get $now
        i64.store
        local.get $src
        i32.const 2
        local.get $cur_term
        local.get $self
        i32.const 0
        call $send_msg
        drop
      end
      return
    end
    local.get $msg_type
    i32.const 2
    i32.eq
    if ;; label = @1
      i32.const 8
      i32.load
      i32.const 1
      i32.eq
      local.get $term
      local.get $cur_term
      i32.eq
      i32.and
      if ;; label = @2
        i32.const 12
        i32.load
        i32.const 1
        local.get $src
        i32.shl
        i32.or
        local.set $mask
        i32.const 12
        local.get $mask
        i32.store
        local.get $mask
        i32.popcnt
        local.get $quorum
        i32.ge_s
        if ;; label = @3
          i32.const 8
          i32.const 2
          i32.store
          i32.const 16
          local.get $now
          i64.store
          i32.const 56
          local.get $now
          i64.store
          i32.const 3
          local.get $cur_term
          local.get $self
          i32.const 0
          call $broadcast
        end
      end
      return
    end
    local.get $msg_type
    i32.const 3
    i32.eq
    if ;; label = @1
      local.get $term
      local.get $cur_term
      i32.ge_s
      if ;; label = @2
        i32.const 8
        i32.const 0
        i32.store
        i32.const 16
        local.get $now
        i64.store
        local.get $src
        i32.const 6
        local.get $cur_term
        local.get $self
        i32.const 0
        call $send_msg
        drop
      end
      return
    end
    local.get $msg_type
    i32.const 6
    i32.eq
    if ;; label = @1
      i32.const 8
      i32.load
      i32.const 2
      i32.eq
      local.get $term
      local.get $cur_term
      i32.eq
      i32.and
      if ;; label = @2
        i32.const 56
        local.get $now
        i64.store
      end
      return
    end
    local.get $msg_type
    i32.const 4
    i32.eq
    if ;; label = @1
      local.get $term
      local.get $cur_term
      i32.ge_s
      if ;; label = @2
        i32.const 8
        i32.const 0
        i32.store
        i32.const 16
        local.get $now
        i64.store
        local.get $term
        local.get $key
        local.get $val
        call $apply_kv
        local.get $src
        i32.const 5
        local.get $cur_term
        local.get $key
        local.get $val
        call $send_msg
        drop
      end
      return
    end
    local.get $msg_type
    i32.const 5
    i32.eq
    if ;; label = @1
      i32.const 8
      i32.load
      i32.const 2
      i32.eq
      local.get $term
      local.get $cur_term
      i32.eq
      i32.and
      if ;; label = @2
        i32.const 56
        local.get $now
        i64.store
        i32.const 44
        i32.load
        i32.const 1
        i32.eq
        local.get $key
        i32.const 32
        i32.load
        i32.eq
        local.get $val
        i32.const 36
        i32.load
        i32.eq
        i32.and
        i32.and
        if ;; label = @3
          i32.const 40
          i32.load
          i32.const 1
          local.get $src
          i32.shl
          i32.or
          local.set $mask
          i32.const 40
          local.get $mask
          i32.store
          local.get $mask
          i32.popcnt
          local.get $quorum
          i32.ge_s
          if ;; label = @4
            i32.const 44
            i32.const 0
            i32.store
            local.get $cur_term
            local.get $key
            local.get $val
            call $apply_kv
            i32.const 4104
            i32.const 4104
            i32.load
            i32.const 1
            i32.add
            i32.store
            i32.const 4108
            local.get $cur_term
            i32.store
            i32.const 4112
            local.get $val
            i32.store
            local.get $cur_term
            local.get $key
            local.get $val
            call $log_commit
          end
        end
      end
      return
    end
  )
  (func (;11;) (type 7) (result i32)
    i32.const 8
    i32.load
  )
  (func (;12;) (type 7) (result i32)
    i32.const 4096
    i32.load
  )
  (func (;13;) (type 7) (result i32)
    i32.const 4104
    i32.load
  )
  (func (;14;) (type 8) (param $key i32) (result i32)
    i32.const 4352
    local.get $key
    i32.const 63
    i32.and
    i32.const 2
    i32.shl
    i32.add
    i32.load
  )
)

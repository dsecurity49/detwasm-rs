use detwasm_sansio::{always_lt, export_det_state_machine, sometimes_gt, DetHost, DetStateMachine, Msg};

const MSG_VOTE_REQ: i32 = 1;
const MSG_VOTE_RESP: i32 = 2;
const MSG_HEARTBEAT: i32 = 3;
const MSG_APPEND: i32 = 4;
const MSG_APPEND_ACK: i32 = 5;

#[derive(Default)]
pub struct SansIoLeaseKv {
    node_id: i32,
    num_nodes: i32,
    bug_mode: i32,
    term: i32,
    voted_for: i32,
    is_leader: bool,
    votes: i32,
    last_contact_ms: i64,
    election_timeout_ms: i64,
    pending_key: i32,
    pending_val: i32,
    pending_acks: i32,
    has_pending: bool,
}

impl DetStateMachine for SansIoLeaseKv {
    fn init(&mut self, node_id: i32, num_nodes: i32, bug_mode: i32) {
        self.node_id = node_id;
        self.num_nodes = num_nodes;
        self.bug_mode = bug_mode;
        self.term = 0;
        self.voted_for = -1;
        self.is_leader = false;
        self.votes = 0;
        self.last_contact_ms = 0;
        self.election_timeout_ms = 60 + (node_id as i64) * 25;
        self.has_pending = false;
    }

    fn on_tick<H: DetHost>(&mut self, host: &mut H) {
        let now = host.now_ms();
        if self.is_leader {
            for peer in 0..self.num_nodes {
                if peer != self.node_id {
                    host.send(peer, MSG_HEARTBEAT, self.term, 0, 0);
                }
            }
            return;
        }
        if now - self.last_contact_ms >= self.election_timeout_ms {
            self.term += 1;
            always_lt!(host, "term_bounded", i64::from(self.term), 1000);
            self.voted_for = self.node_id;
            self.votes = 1;
            self.last_contact_ms = now;
            self.election_timeout_ms = 60 + (host.rand_u64() % 60) as i64;
            for peer in 0..self.num_nodes {
                if peer != self.node_id {
                    host.send(peer, MSG_VOTE_REQ, self.term, 0, 0);
                }
            }
        }
    }

    fn on_message<H: DetHost>(&mut self, host: &mut H, msg: Msg) {
        let now = host.now_ms();
        if msg.term > self.term {
            self.term = msg.term;
            self.voted_for = -1;
            self.is_leader = false;
            self.has_pending = false;
        }
        match msg.msg_type {
            MSG_VOTE_REQ => {
                if msg.term == self.term && (self.voted_for == -1 || self.voted_for == msg.src) {
                    self.voted_for = msg.src;
                    self.last_contact_ms = now;
                    host.send(msg.src, MSG_VOTE_RESP, self.term, 0, 1);
                }
            }
            MSG_VOTE_RESP => {
                if msg.term == self.term && msg.val == 1 && !self.is_leader {
                    self.votes += 1;
                    if self.votes * 2 > self.num_nodes {
                        self.is_leader = true;
                        sometimes_gt!(host, "leader_elected_votes", i64::from(self.votes), i64::from(self.num_nodes / 2));
                        self.last_contact_ms = now;
                    }
                }
            }
            MSG_HEARTBEAT => {
                if msg.term >= self.term {
                    self.last_contact_ms = now;
                }
            }
            MSG_APPEND => {
                if msg.term >= self.term {
                    self.last_contact_ms = now;
                    host.send(msg.src, MSG_APPEND_ACK, self.term, msg.key, msg.val);
                }
            }
            MSG_APPEND_ACK => {
                if self.is_leader && msg.term == self.term && self.has_pending && msg.key == self.pending_key {
                    self.pending_acks += 1;
                    if self.pending_acks * 2 > self.num_nodes {
                        host.commit(self.term, self.pending_key, self.pending_val);
                        self.has_pending = false;
                    }
                }
            }
            _ => {}
        }
    }

    fn on_client_write<H: DetHost>(&mut self, host: &mut H, key: i32, val: i32) -> i32 {
        if !self.is_leader {
            return 0;
        }
        if self.bug_mode == 1 {
            // Intentional stale-leader bug: commits immediately without quorum acks,
            // allowing a partitioned stale leader to split-brain against a higher term.
            host.commit(self.term, key, val);
            return 1;
        }
        self.pending_key = key;
        self.pending_val = val;
        self.pending_acks = 1;
        self.has_pending = true;
        for peer in 0..self.num_nodes {
            if peer != self.node_id {
                host.send(peer, MSG_APPEND, self.term, key, val);
            }
        }
        1
    }
}

export_det_state_machine!(SansIoLeaseKv);

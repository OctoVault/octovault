package controller

import (
	"sync"
	"time"

	"k8s.io/apimachinery/pkg/types"
)

// objectState OctoVault 하나에 대해 reconcile 사이에 메모리에 남겨 두는 것.
//
// 이름으로 찾고 UID 를 함께 기록한다. 같은 이름으로 다시 만든 OctoVault(UID 가 다름)는 빈 상태에서 시작하고,
// OctoVault 가 지워지면(삭제 처리를 마쳤거나 이미 없으면) 한 번에 지운다. 항목마다 맵을 따로 두면 정리하는
// 곳을 하나라도 빠뜨릴 때 지워진 OctoVault 의 항목이 프로세스가 끝날 때까지 남는다.
type objectState struct {
	uid types.UID

	// pollInterval 마지막으로 본 poll 주기. rate limiter 가 재시도 간격의 상한으로 쓴다(retryDelayCap).
	// rate limiter 는 객체가 아니라 요청(이름)만 받으므로 reconcile 이 남겨 둔다.
	pollInterval time.Duration

	// warnedPollInterval 이미 알린, 해석할 수 없는 pollInterval 값.
	warnedPollInterval string

	// warnedReservedKeys 이미 알린, values.yaml 에서 무시한 octovault.it 키 목록.
	warnedReservedKeys string

	// migrated 이전 버전이 남긴 모양의 대상(ownerReference, 놓아준 뒤 남은 표시)을 이미 모두 정리했다(migrateLegacyTargets).
	migrated bool

	// targetConflicts 대상 쓰기가 연속으로 conflict 난 횟수(tolerateTargetConflict). conflict 가 아닌 결과로
	// reconcile 이 끝나면 0 으로 돌아간다.
	targetConflicts int

	// staleCleared 이 프로세스가 API 서버에서 읽어, 이 OctoVault 소유로 남은 것이 없다고 확인한 이전 종류의 대상.
	// 여기 있는 것만 대상 메타데이터 캐시로 본다(deleteStaleTarget).
	staleCleared map[staleTarget]bool
}

// staleTarget 종류가 바뀌어 남았을 수 있는 대상 하나(종류, 이름). 네임스페이스는 언제나 OctoVault 의 것이다.
type staleTarget struct {
	kind, name string
}

// setStaleCleared t 를 남은 것이 없다고 확인한 대상으로 기록하거나(cleared) 기록을 지운다.
func (s *objectState) setStaleCleared(t staleTarget, cleared bool) {
	if !cleared {

		delete(s.staleCleared, t)
		return
	}

	if s.staleCleared == nil {

		s.staleCleared = map[staleTarget]bool{}
	}

	s.staleCleared[t] = true
}

// objectStates 이름별 objectState. 서로 다른 OctoVault 는 여러 worker 가 동시에 reconcile 하므로 잠근다.
type objectStates struct {
	mu sync.Mutex
	m  map[types.NamespacedName]*objectState
}

// update key 의 상태를 fn 으로 읽거나 고친다. 기록된 UID 가 uid 와 다르면 빈 상태에서 시작한다.
func (s *objectStates) update(key types.NamespacedName, uid types.UID, fn func(*objectState)) {

	s.mu.Lock()
	defer s.mu.Unlock()

	if s.m == nil {

		s.m = map[types.NamespacedName]*objectState{}
	}

	st, ok := s.m[key]
	if !ok || st.uid != uid {

		st = &objectState{uid: uid}
		s.m[key] = st
	}

	fn(st)
}

// forget key 의 상태를 지운다.
func (s *objectStates) forget(key types.NamespacedName) {

	s.mu.Lock()
	defer s.mu.Unlock()

	delete(s.m, key)
}

// pollInterval key 에 마지막으로 기록한 poll 주기. 아직 없으면 false.
func (s *objectStates) pollInterval(key types.NamespacedName) (time.Duration, bool) {

	s.mu.Lock()
	defer s.mu.Unlock()

	st, ok := s.m[key]
	if !ok || st.pollInterval == 0 {

		return 0, false
	}

	return st.pollInterval, true
}

// warnChanged 같은 값을 한 번만 알리기 위한 기록(warnOnce). *last 와 v 가 다르면 v 로 바꾸고 true 를 돌려준다.
// v 가 비면(알릴 것이 없어짐) 기록을 지워, 같은 값이 다시 나타나면 다시 알린다.
func warnChanged(last *string, v string) bool {
	if v == "" || *last == v {

		*last = v
		return false
	}

	*last = v

	return true
}
